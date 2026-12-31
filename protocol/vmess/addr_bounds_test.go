package vmess

import (
	"testing"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/stretchr/testify/assert"
)

// TestCompleteFromInstructionDataShortDomainBlock: the domain branch used to
// read the length byte at offset 41 before checking it exists, so a 41-byte
// (truncated or forged) domain block panicked instead of returning an error.
func TestCompleteFromInstructionDataShortDomainBlock(t *testing.T) {
	data := make([]byte, 41)
	data[40] = byte(protocol.MetadataTypeDomain)
	var m Metadata
	assert.Error(t, m.CompleteFromInstructionData(data))
}
