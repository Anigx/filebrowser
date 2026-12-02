package users

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

const MaxSecurityKeys = 5
const MaxSecurityKeyUsernameBytes = 256

const securityHandleSize = 32
const securityHandleDomain = "filebrowser:webauthn:handle:"

// NewSecurityHandle returns the stable WebAuthn user handle for an account.
// The handle is derived from the account ID, so a discoverable assertion can
// resolve its account without a username or a second index.
func NewSecurityHandle(id uint) []byte {
	handle := make([]byte, securityHandleSize)
	binary.BigEndian.PutUint64(handle, uint64(id))
	sum := sha256.Sum256(append([]byte(securityHandleDomain), handle[:8]...))
	copy(handle[8:], sum[:securityHandleSize-8])
	return handle
}

// SecurityHandleID returns the account ID encoded in a WebAuthn user handle.
// It rejects random legacy handles, which cannot be used for usernameless login.
func SecurityHandleID(handle []byte) (uint, bool) {
	if len(handle) != securityHandleSize {
		return 0, false
	}
	id := binary.BigEndian.Uint64(handle[:8])
	if id == 0 || id > uint64(^uint(0)) {
		return 0, false
	}
	if !bytes.Equal(handle, NewSecurityHandle(uint(id))) {
		return 0, false
	}
	return uint(id), true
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
	Handle []byte // Stable WebAuthn user handle while keys are enrolled.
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
