package hysteria2

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExportToURLKeepsSalamanderObfs covers a node imported from a link:
// ExportToURL used to drop obfs/obfs-password, so every re-export (node
// import, subscription regeneration) silently lost the obfuscation.
func TestExportToURLKeepsSalamanderObfs(t *testing.T) {
	s, err := ParseHysteria2URL("hysteria2://pw@example.com:443/?obfs=salamander&obfs-password=obfspw&sni=example.com#node")
	require.NoError(t, err)
	require.Equal(t, "obfspw", s.ObfsPassword)

	exported := s.ExportToURL()
	assert.True(t, strings.Contains(exported, "obfs=salamander"), "export lost the obfs: %s", exported)
	roundTripped, err := ParseHysteria2URL(s.ExportToURL())
	require.NoError(t, err)
	assert.Equal(t, "obfspw", roundTripped.ObfsPassword)
}
