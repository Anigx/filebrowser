package users

import (
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

// legacyDeterministicHandle reproduces the handle derivation of earlier
// releases: the first eight bytes encode the account ID and the rest is a hash
// of that ID. It must never equal a generated handle, otherwise handles are
// predictable from the account ID.
func legacyDeterministicHandle(id uint) []byte {
	handle := make([]byte, SecurityHandleSize)
	binary.BigEndian.PutUint64(handle, uint64(id))
	sum := sha256.Sum256(append([]byte("filebrowser:webauthn:handle:"), handle[:8]...))
	copy(handle[8:], sum[:SecurityHandleSize-8])
	return handle
}

func TestSecurityHandleIsRandomAndNotDerivedFromAccount(t *testing.T) {
	first, err := NewSecurityHandle()
	require.NoError(t, err)
	second, err := NewSecurityHandle()
	require.NoError(t, err)

	require.Len(t, first, SecurityHandleSize)
	require.Len(t, second, SecurityHandleSize)
	require.NotEqual(t, first, second)

	// No account ID may predict the handle. If the old deterministic
	// derivation returns, these comparisons fail.
	for id := uint(1); id <= 64; id++ {
		require.NotEqual(t, legacyDeterministicHandle(id), first, "handle is derived from account %d", id)
		require.NotEqual(t, legacyDeterministicHandle(id), second, "handle is derived from account %d", id)
	}

	// The first eight bytes must not encode an account ID either.
	for id := uint(1); id <= 64; id++ {
		require.NotEqual(t, binary.BigEndian.Uint64(first[:8]), uint64(id))
		require.NotEqual(t, binary.BigEndian.Uint64(second[:8]), uint64(id))
	}
}

func TestSecurityHandlesDifferPerAccount(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 32; i++ {
		handle, err := NewSecurityHandle()
		require.NoError(t, err)
		require.NotContains(t, seen, string(handle))
		seen[string(handle)] = true
	}
}

func TestValidSecurityHandle(t *testing.T) {
	handle, err := NewSecurityHandle()
	require.NoError(t, err)
	require.True(t, ValidSecurityHandle(handle))
	require.False(t, ValidSecurityHandle(nil))
	require.False(t, ValidSecurityHandle(make([]byte, SecurityHandleSize-1)))
	require.False(t, ValidSecurityHandle(make([]byte, SecurityHandleSize+1)))
}

func TestLegacySecurityHandleIsDetectedForItsOwnAccountOnly(t *testing.T) {
	for id := uint(1); id <= 8; id++ {
		legacy := legacyDeterministicHandle(id)
		require.True(t, ValidSecurityHandle(legacy))
		require.True(t, IsLegacySecurityHandle(id, legacy))
		require.False(t, AcceptsStoredSecurityHandle(id, legacy))
		require.False(t, IsLegacySecurityHandle(id+1, legacy), "another account must not claim the handle")

		handle, err := NewSecurityHandle()
		require.NoError(t, err)
		require.False(t, IsLegacySecurityHandle(id, handle))
		require.True(t, AcceptsStoredSecurityHandle(id, handle))
	}
	require.False(t, IsLegacySecurityHandle(1, nil))
}
