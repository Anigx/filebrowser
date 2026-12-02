package users

import (
	"crypto/rand"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

const MaxSecurityKeys = 5
const MaxSecurityKeyUsernameBytes = 256

const SecurityHandleSize = 32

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
// handle. It does not establish that any account owns the handle.
func ValidSecurityHandle(handle []byte) bool {
	return len(handle) == SecurityHandleSize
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
