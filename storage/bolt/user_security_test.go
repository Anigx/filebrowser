package bolt

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asdine/storm/v3"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"
	"gopkg.in/yaml.v3"

	fberrors "github.com/filebrowser/filebrowser/v2/errors"
	"github.com/filebrowser/filebrowser/v2/sessions"
	"github.com/filebrowser/filebrowser/v2/settings"
	"github.com/filebrowser/filebrowser/v2/users"
)

func TestSecurityStateAtomicAndPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	db, err := storm.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	st, err := NewStorage(db)
	require.NoError(t, err)

	u := &users.User{Username: "alice", Password: "previous-hash", Scope: "/alice"}
	require.NoError(t, st.Users.Save(u))
	initial, err := st.SecurityKeys.Get(u.ID)
	require.NoError(t, err)
	require.Zero(t, initial.Epoch)

	enroll := func(_ *users.User, state *users.SecurityState) error {
		state.Handle = []byte("01234567890123456789012345678901")
		state.Keys = []users.SecurityKey{{
			Label: "test key", CreatedAt: time.Now(),
			Credential: webauthn.Credential{ID: []byte("test-credential"), PublicKey: []byte("test-public-key")},
		}}
		return nil
	}
	cancel := errors.New("canceled")
	require.ErrorIs(t, st.SecurityKeys.Change(u.ID, 0, func(account *users.User, state *users.SecurityState) error {
		require.NoError(t, enroll(account, state))
		return cancel
	}), cancel)
	before, err := st.Users.Get("", false, u.ID)
	require.NoError(t, err)
	require.Equal(t, "previous-hash", before.Password)
	require.False(t, before.KeyOnly)

	require.NoError(t, st.SecurityKeys.Change(u.ID, 0, enroll))
	require.Error(t, st.SecurityKeys.Change(u.ID, 0, func(*users.User, *users.SecurityState) error {
		t.Error("stale callback executed")
		return nil
	}))
	require.NoError(t, db.Close())
	db, err = storm.Open(path)
	require.NoError(t, err)
	st, err = NewStorage(db)
	require.NoError(t, err)

	enrolled, err := st.Users.Get("", false, "alice")
	require.NoError(t, err)
	require.False(t, enrolled.KeyOnly)
	require.True(t, enrolled.HasSecurityKeys)
	require.EqualValues(t, 1, enrolled.SessionVersion)
	require.Equal(t, "previous-hash", enrolled.Password)
	state, err := st.SecurityKeys.Get(u.ID)
	require.NoError(t, err)
	require.Empty(t, state.RetiredHash)
	require.True(t, state.PasswordFallback)
	require.Len(t, state.Keys, 1)
	require.ErrorIs(t, st.Users.Update(&users.User{ID: u.ID, Username: strings.Repeat("a", 257)}, "Username"), fberrors.ErrInvalidDataType)

	original := state.Keys[0].Credential
	verified := original
	verified.Authenticator.SignCount = 3
	require.NoError(t, st.SecurityKeys.UpdateCredential(u.ID, state.Epoch, original, verified))
	stale := original
	stale.Authenticator.SignCount = 2
	require.Error(t, st.SecurityKeys.UpdateCredential(u.ID, state.Epoch, original, stale))
	currentKeys, err := st.SecurityKeys.Get(u.ID)
	require.NoError(t, err)
	require.Equal(t, state.Epoch, currentKeys.Epoch, "reading a key must not revoke current sessions")
	require.EqualValues(t, 3, currentKeys.Keys[0].Credential.Authenticator.SignCount)

	publicUser := *enrolled
	publicUser.Password = "" // As in the user HTTP API.
	for _, encode := range []func(any) ([]byte, error){json.Marshal, yaml.Marshal} {
		out, err := encode(publicUser)
		require.NoError(t, err)
		require.NotContains(t, string(out), "test-public-key")
		require.NotContains(t, string(out), "previous-hash")
		require.NotContains(t, string(out), "essionVersion")
		require.NotContains(t, string(out), "essionversion")
		require.NotContains(t, string(out), "eyOnly")
		require.NotContains(t, string(out), "keyonly")
		require.NotContains(t, strings.ToLower(string(out)), "hassecuritykeys")
	}

	before.Locale = "de"
	require.Error(t, st.Users.Update(before))
	require.NoError(t, st.Users.Update(&users.User{ID: u.ID, Locale: "de"}, "Locale"))
	updated, err := st.Users.Get("", false, u.ID)
	require.NoError(t, err)
	require.True(t, updated.HasSecurityKeys)
	require.False(t, updated.KeyOnly)
	require.EqualValues(t, 1, updated.SessionVersion, "profile preferences must not sign the user out")
	require.Equal(t, "de", updated.Locale)
	require.Equal(t, enrolled.Password, updated.Password)

	updated.Locale = "en"
	updated.Password = "replacement-hash"
	require.NoError(t, st.Users.Update(updated))
	snapshot, err := st.SecurityKeys.Get(u.ID)
	require.NoError(t, err)
	require.EqualValues(t, 2, snapshot.Epoch)
	require.Len(t, snapshot.Keys, 1)
	require.Empty(t, snapshot.RetiredHash)

	// Simulate data written by the previous version, before PasswordFallback.
	require.NoError(t, db.Bolt.Update(func(tx *bolt.Tx) error {
		snapshot.PasswordFallback = false
		snapshot.RetiredHash = "retired-hash"
		return writeUserSecurity(tx, u.ID, snapshot)
	}))
	legacy, err := st.Users.Get("", false, u.ID)
	require.NoError(t, err)
	require.True(t, legacy.KeyOnly)
	require.True(t, legacy.HasSecurityKeys)
	require.Equal(t, "replacement-hash", legacy.Password)
	require.ErrorIs(t, st.Users.Update(&users.User{ID: u.ID, Password: "retired-hash"}, "Password"), users.ErrKeyOnlyAccount)
	require.ErrorIs(t, st.SecurityKeys.Change(u.ID, snapshot.Epoch, func(_ *users.User, state *users.SecurityState) error {
		state.Keys = nil
		return nil
	}), fberrors.ErrEmptyPassword)
	require.NoError(t, st.SecurityKeys.Change(u.ID, snapshot.Epoch, func(user *users.User, state *users.SecurityState) error {
		user.Password = "new-fallback-hash"
		state.PasswordFallback = true
		return nil
	}))
	require.NoError(t, st.SecurityKeys.Change(u.ID, snapshot.Epoch+1, func(_ *users.User, state *users.SecurityState) error {
		state.Keys = nil
		return nil
	}))
	reset, err := st.Users.Get("", false, u.ID)
	require.NoError(t, err)
	require.False(t, reset.HasSecurityKeys)
	require.False(t, reset.KeyOnly)
	require.Equal(t, "new-fallback-hash", reset.Password)

	require.NoError(t, st.Users.Delete(u.ID))
	_, err = st.SecurityKeys.Get(u.ID)
	require.ErrorIs(t, err, fberrors.ErrNotExist)
}

func TestAccountWriteChecksSessionAndTargetAtCommit(t *testing.T) {
	db, err := storm.Open(filepath.Join(t.TempDir(), "db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	st, err := NewStorage(db)
	require.NoError(t, err)
	admin := &users.User{Username: "admin", Password: "hash", Perm: users.Permissions{Admin: true}}
	target := &users.User{Username: "target", Password: "hash"}
	require.NoError(t, st.Users.Save(admin))
	require.NoError(t, st.Users.Save(target))
	require.NoError(t, st.Sessions.Create(sessions.Session{ID: "live", UserID: admin.ID, ExpiresAt: time.Now().Add(time.Hour)}))
	approval := users.WriteApproval{ActorID: admin.ID, SessionID: "live"}
	require.ErrorIs(t, st.SecurityKeys.InsertApproved(approval, target), fberrors.ErrInvalidDataType)
	set := &settings.Settings{Key: []byte("settings-test-key")}
	require.NoError(t, st.Settings.SaveApproved(set, approval))
	require.NoError(t, st.SecurityKeys.UpdateApproved(approval, &users.User{ID: target.ID, Scope: "/new"}, "Scope"))
	require.ErrorIs(t, st.SecurityKeys.UpdateApproved(approval, &users.User{ID: target.ID, Scope: "/stale"}, "Scope"), users.ErrStaleSecurityState)
	require.NoError(t, st.Sessions.Revoke("live"))
	approval.TargetEpoch = 1
	require.Error(t, st.SecurityKeys.DeleteApproved(approval, target.ID))
	require.Error(t, st.SecurityKeys.InsertApproved(approval, &users.User{Username: "fresh", Password: "hash"}))
	set.Signup = true
	require.ErrorIs(t, st.Settings.SaveApproved(set, approval), fberrors.ErrPermissionDenied)
	persisted, err := st.Settings.Get()
	require.NoError(t, err)
	require.False(t, persisted.Signup)
	got, err := st.Users.Get("", false, target.ID)
	require.NoError(t, err)
	require.Equal(t, "/new", got.Scope)
}

func legacySecurityHandle(id uint) []byte {
	handle := make([]byte, users.SecurityHandleSize)
	binary.BigEndian.PutUint64(handle, uint64(id))
	sum := sha256.Sum256(append([]byte("filebrowser:webauthn:handle:"), handle[:8]...))
	copy(handle[8:], sum[:users.SecurityHandleSize-8])
	return handle
}

func TestStoredLegacyDerivedHandleNeverResolvesAndIsReplacedOnWrite(t *testing.T) {
	db, err := storm.Open(filepath.Join(t.TempDir(), "db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	st, err := NewStorage(db)
	require.NoError(t, err)

	account := &users.User{Username: "legacy-handle", Password: "hash"}
	require.NoError(t, st.Users.Save(account))
	legacy := legacySecurityHandle(account.ID)
	require.True(t, users.ValidSecurityHandle(legacy))
	require.True(t, users.IsLegacySecurityHandle(account.ID, legacy))

	// Persist the state an intermediate release left behind: a deterministic
	// handle with enrolled keys. Writing through Change would already heal it,
	// so seed the bucket directly.
	require.NoError(t, db.Bolt.Update(func(tx *bolt.Tx) error {
		return writeUserSecurity(tx, account.ID, users.SecurityState{
			Handle: legacy,
			Keys: []users.SecurityKey{{
				Credential: webauthn.Credential{ID: []byte("legacy-credential"), PublicKey: []byte("pub")},
			}},
		})
	}))

	_, ok, err := st.SecurityKeys.FindByHandle(legacy)
	require.NoError(t, err)
	require.False(t, ok, "a stored handle derived from the account ID must not resolve")

	require.NoError(t, st.SecurityKeys.Change(account.ID, 0, func(*users.User, *users.SecurityState) error {
		return nil
	}))
	healed, err := st.SecurityKeys.Get(account.ID)
	require.NoError(t, err)
	require.Len(t, healed.Keys, 1)
	require.NotEqual(t, legacy, healed.Handle)
	require.True(t, users.ValidSecurityHandle(healed.Handle))
	require.False(t, users.IsLegacySecurityHandle(account.ID, healed.Handle))

	owner, ok, err := st.SecurityKeys.FindByHandle(healed.Handle)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, account.ID, owner)
	_, ok, err = st.SecurityKeys.FindByHandle(legacy)
	require.NoError(t, err)
	require.False(t, ok)
}

func TestSecurityHandlesAreRandomAccountScopedAndStable(t *testing.T) {
	db, err := storm.Open(filepath.Join(t.TempDir(), "db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	st, err := NewStorage(db)
	require.NoError(t, err)

	alice := &users.User{Username: "alice", Password: "hash"}
	bob := &users.User{Username: "bob", Password: "hash"}
	require.NoError(t, st.Users.Save(alice))
	require.NoError(t, st.Users.Save(bob))
	aliceHandle, err := users.NewSecurityHandle()
	require.NoError(t, err)
	bobHandle, err := users.NewSecurityHandle()
	require.NoError(t, err)
	enroll := func(account *users.User, handle []byte) {
		require.NoError(t, st.SecurityKeys.Change(account.ID, 0, func(_ *users.User, state *users.SecurityState) error {
			state.Handle = handle
			state.Keys = []users.SecurityKey{{
				Credential: webauthn.Credential{ID: []byte(account.Username), PublicKey: []byte("pub")},
			}}
			return nil
		}))
	}
	enroll(alice, aliceHandle)
	enroll(bob, bobHandle)

	for account, handle := range map[*users.User][]byte{alice: aliceHandle, bob: bobHandle} {
		state, err := st.SecurityKeys.Get(account.ID)
		require.NoError(t, err)
		require.Equal(t, handle, state.Handle)
		require.NotEqual(t, legacySecurityHandle(account.ID), state.Handle,
			"handle must not be derivable from account %d", account.ID)
		owner, ok, err := st.SecurityKeys.FindByHandle(state.Handle)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, account.ID, owner)
	}
	require.NotEqual(t, aliceHandle, bobHandle)

	// Changing the account must keep its handle; otherwise credentials enrolled
	// earlier would stop resolving.
	before, err := st.SecurityKeys.Get(alice.ID)
	require.NoError(t, err)
	require.NoError(t, st.SecurityKeys.Change(alice.ID, before.Epoch, func(_ *users.User, state *users.SecurityState) error {
		state.PasswordFallback = true
		return nil
	}))
	after, err := st.SecurityKeys.Get(alice.ID)
	require.NoError(t, err)
	require.Equal(t, aliceHandle, after.Handle)
	require.NotEqual(t, legacySecurityHandle(alice.ID), after.Handle)

	unknown, err := users.NewSecurityHandle()
	require.NoError(t, err)
	_, ok, err := st.SecurityKeys.FindByHandle(unknown)
	require.NoError(t, err)
	require.False(t, ok)
	_, ok, err = st.SecurityKeys.FindByHandle(legacySecurityHandle(alice.ID))
	require.NoError(t, err)
	require.False(t, ok)
	_, ok, err = st.SecurityKeys.FindByHandle(nil)
	require.NoError(t, err)
	require.False(t, ok)
}
