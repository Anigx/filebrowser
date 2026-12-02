package users

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSecurityHandleIsStableAndAccountBound(t *testing.T) {
	first := NewSecurityHandle(7)
	require.Len(t, first, 32)
	require.Equal(t, first, NewSecurityHandle(7))
	require.NotEqual(t, first, NewSecurityHandle(8))

	id, ok := SecurityHandleID(first)
	require.True(t, ok)
	require.Equal(t, uint(7), id)

	_, ok = SecurityHandleID(nil)
	require.False(t, ok)
	_, ok = SecurityHandleID(make([]byte, 32))
	require.False(t, ok)

	// A legacy random handle whose first eight bytes happen to encode an
	// account must still be rejected: only the derived value is accepted.
	legacy := bytes.Repeat([]byte{0x5a}, 32)
	binary.BigEndian.PutUint64(legacy, 7)
	_, ok = SecurityHandleID(legacy)
	require.False(t, ok)
}
