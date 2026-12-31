package shadowsocks

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestParseSip003OptsPrefixesPluginPath: SIP003 carries the plugin path
// without its leading slash; v2ray-plugin expects "/<path>", and a bare
// path produced a 404 on every websocket handshake.
func TestParseSip003OptsPrefixesPluginPath(t *testing.T) {
	assert.Equal(t, "/webpath", ParseSip003Opts("tls;host=example.com;path=webpath").Path)
	assert.Equal(t, "/already", ParseSip003Opts("path=/already").Path)
	assert.Equal(t, "", ParseSip003Opts("tls;host=example.com").Path)
}
