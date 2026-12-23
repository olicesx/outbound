package vision

import (
	"bytes"
	"testing"
)

// A Vision frame carries a 16-bit content length. Writing a larger payload must
// be refused before anything reaches the wire instead of wrapping the length
// field and desynchronizing the stream.
func TestWritePaddingRejectsOversizedFrame(t *testing.T) {
	var buf bytes.Buffer
	if err := writePadding(&buf, make([]byte, 0x10000), commandPaddingContinue, nil, false); err == nil {
		t.Fatal("writePadding accepted a payload larger than the 16-bit content length")
	}
	if buf.Len() != 0 {
		t.Fatalf("writePadding emitted %d bytes before rejecting the payload", buf.Len())
	}
}
