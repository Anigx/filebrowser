package users

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

const MaxSecurityKeys = 5
const MaxSecurityKeyUsernameBytes = 256

const SecurityHandleSize = 32

const legacySecurityHandleDomain = "filebrowser:webauthn:handle:"

// NewSecurityHandle returns a fresh random WebAuthn user handle.
// A handle is stored per account and must not be derivable from the account ID,
// because a deterministic handle lets anyone compute the handles of all
// accounts and use response timing to learn which accounts registered keys.
func NewSecurityHandle() ([]byte, error) {
	handle := make([]byte, SecurityHandleSize)
	if _, err := rand.Read(handle); err != nil {
		return nil, err
	}
	return handle, nil
}

// ValidSecurityHandle reports whether handle has the size of a generated
// handle. It does not establish that any account owns the handle, and it does
// not reject a deterministic handle from an earlier release; use
// IsLegacySecurityHandle for that.
func ValidSecurityHandle(handle []byte) bool {
	return len(handle) == SecurityHandleSize
}

// IsLegacySecurityHandle reports whether handle is the deterministic handle
// that an earlier release derived from the account ID. The account ID is an
// input, never an output: this function only recognizes stored handles that
// must not be accepted or resolved, so it cannot be used to look up accounts.
func IsLegacySecurityHandle(id uint, handle []byte) bool {
	if len(handle) != SecurityHandleSize {
		return false
	}
	derived := make([]byte, SecurityHandleSize)
	binary.BigEndian.PutUint64(derived, uint64(id))
	sum := sha256.Sum256(append([]byte(legacySecurityHandleDomain), derived[:8]...))
	copy(derived[8:], sum[:SecurityHandleSize-8])
	return bytes.Equal(handle, derived)
}

// AcceptsStoredSecurityHandle reports whether a stored handle may be used for
// an account. It rejects both malformed handles and legacy deterministic
// handles, which anyone can derive from the account ID.
func AcceptsStoredSecurityHandle(id uint, handle []byte) bool {
	return ValidSecurityHandle(handle) && !IsLegacySecurityHandle(id, handle)
}

var (
	ErrStaleSecurityState = errors.New("account changed; try again")
	ErrKeyOnlyAccount     = errors.New("account uses security keys")
)

// SecurityKey is private authentication state, not part of a user API record.
type SecurityKey struct {
	Label      string
	CreatedAt  time.Time
	Credential webauthn.Credential
}

type SecurityState struct {
	Epoch  uint64 // Invalidates sessions and ceremonies after account changes.
	Handle []byte // Random WebAuthn user handle while keys are enrolled.
	Keys   []SecurityKey
	// RetiredHash prevents legacy accounts from reusing their retired password.
	RetiredHash string
	// PasswordFallback is absent (false) in legacy data.
	PasswordFallback bool
	// AllowPasswordLogin is an explicit opt-in for enrolled accounts. The zero
	// value also protects accounts enrolled before this policy was introduced.
	AllowPasswordLogin bool
}

func (s SecurityState) RequiresSecurityKey() bool {
	return len(s.Keys) != 0 && !s.AllowPasswordLogin
}

type SecurityStore interface {
	Get(userID uint) (SecurityState, error)
	Any() (bool, error)
	// FindByHandle scans stored security states for the account that owns a
	// WebAuthn user handle. It returns no match for missing or legacy handles.
	FindByHandle(handle []byte) (userID uint, ok bool, err error)
	Change(userID uint, epoch uint64, apply func(*User, *SecurityState) error) error
	UpdateCredential(userID uint, epoch uint64, previous, verified webauthn.Credential) error
	ChangeApproved(approval WriteApproval, id uint, apply func(*User, *SecurityState) error) error
	UpdateApproved(approval WriteApproval, user *User, fields ...string) error
	DeleteApproved(approval WriteApproval, id uint) error
	InsertApproved(approval WriteApproval, user *User) error
}

type WriteApproval struct {
	ActorID     uint
	ActorEpoch  uint64
	SessionID   string
	TargetEpoch uint64
}
