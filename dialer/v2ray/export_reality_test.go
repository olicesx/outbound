package v2ray

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestExportToURLKeepsRealityAuth covers a vless node imported from a link:
// ExportToURL used to drop pbk/sid/spx whenever TLS was enabled, so a
// re-exported Reality node could no longer authenticate.
func TestExportToURLKeepsRealityAuth(t *testing.T) {
	link := "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?" +
		"security=reality&sni=www.microsoft.com&fp=chrome&pbk=jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7roLXTo&" +
		"sid=abcd&spx=%2F&type=ws&host=cdn.example.com&path=%2Fpath#node"
	s, err := ParseVlessURL(link)
	require.NoError(t, err)
	require.Equal(t, "reality", s.TLS)

	roundTripped, err := ParseVlessURL(s.ExportToURL())
	require.NoError(t, err)
	assert.Equal(t, s.PublicKey, roundTripped.PublicKey)
	assert.Equal(t, "abcd", roundTripped.ShortId)
	assert.Equal(t, "/", roundTripped.SpiderX)
	assert.Equal(t, "reality", roundTripped.TLS)
}
