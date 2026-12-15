package vision

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
	"unsafe"

	"github.com/daeuniverse/outbound/netproxy"
)

// rbScript is a scripted conn for the ReadBuffered tests: Read hands out the
// script in order and counts the calls. Once frozen, Read fails with
// errRbFrozen instead of touching the script, which turns "this Read must be
// served from userspace memory" into an observable error rather than a bare
// count.
type rbScript struct {
	script []byte
	reads  int
	frozen bool
}

var errRbFrozen = errors.New("read_buffered_test: underlay read while frozen")

func (s *rbScript) Read(p []byte) (int, error) {
	s.reads++
	if s.frozen {
		return 0, errRbFrozen
	}
	if len(s.script) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.script)
	s.script = s.script[n:]
	return n, nil
}
func (s *rbScript) Write(p []byte) (int, error)      { return len(p), nil }
func (s *rbScript) Close() error                     { return nil }
func (s *rbScript) LocalAddr() net.Addr              { return nil }
func (s *rbScript) RemoteAddr() net.Addr             { return nil }
func (s *rbScript) SetDeadline(time.Time) error      { return nil }
func (s *rbScript) SetReadDeadline(time.Time) error  { return nil }
func (s *rbScript) SetWriteDeadline(time.Time) error { return nil }

// rbParkScript behaves like rbScript but, once its script is spent, parks
// every further Read until release is closed and then reports EOF. entered
// receives a value when a Read parks.
type rbParkScript struct {
	rbScript
	entered chan struct{}
	release chan struct{}
}

func newRbParkScript(script []byte) *rbParkScript {
	return &rbParkScript{
		rbScript: rbScript{script: script},
		entered:  make(chan struct{}, 1),
		release:  make(chan struct{}),
	}
}

func (s *rbParkScript) Read(p []byte) (int, error) {
	s.reads++
	if len(s.script) > 0 {
		n := copy(p, s.script)
		s.script = s.script[n:]
		return n, nil
	}
	select {
	case s.entered <- struct{}{}:
	default:
	}
	<-s.release
	return 0, io.EOF
}

// rbFrame appends one Vision frame: [command][contentLen][paddingLen]
// followed by content and padding. The first frame of a stream also carries
// the user UUID.
func rbFrame(wire *bytes.Buffer, uuid []byte, command byte, content, padding []byte) {
	if uuid != nil {
		wire.Write(uuid)
	}
	wire.WriteByte(command)
	wire.Write(binary.BigEndian.AppendUint16(nil, uint16(len(content))))
	wire.Write(binary.BigEndian.AppendUint16(nil, uint16(len(padding))))
	wire.Write(content)
	wire.Write(padding)
}

var rbUUID = bytes.Repeat([]byte{1}, 16)

func rbVisionConn(overlay netproxy.Conn, underlay net.Conn, input, rawInput string) *Conn {
	vc := &Conn{
		Conn:           underlay,
		overlayConn:    overlay,
		userUUID:       rbUUID,
		readFilterUUID: true,
	}
	if input != "" {
		vc.input = bytes.NewReader([]byte(input))
	}
	if rawInput != "" {
		vc.rawInput = visionTLSRawInput{addr: unsafe.Pointer(bytes.NewBufferString(rawInput))}
	}
	vc.reader = &readWrapper{vision: vc}
	return vc
}

func rbCheckBuffered(t *testing.T, step string, vc *Conn, want int) {
	t.Helper()
	if got := vc.ReadBuffered(); got != want {
		t.Fatalf("%s: ReadBuffered() = %d, want %d", step, got, want)
	}
	// The relay reaches the stream through the generic walk, on the PacketConn
	// the dialer returns; neither may stop at this layer.
	if got := netproxy.ReadBuffered(vc); got != want {
		t.Fatalf("%s: netproxy.ReadBuffered(*Conn) = %d, want %d", step, got, want)
	}
	pc := &PacketConn{Conn: vc}
	if got := netproxy.ReadBuffered(pc); got != want {
		t.Fatalf("%s: netproxy.ReadBuffered(*PacketConn) = %d, want %d", step, got, want)
	}
}

func rbRead(t *testing.T, vc *Conn, p []byte) int {
	t.Helper()
	n, err := vc.Read(p)
	if err != nil {
		t.Fatalf("Read(%d bytes) = %d, %v", len(p), n, err)
	}
	return n
}

// TestConnReadBufferedReportsNothingWhileFramed covers the streams that keep
// Vision framing: input and rawInput refer to TLS state the overlay reads
// through, not bytes the next Read may return directly, so the layer-local
// hint stays zero throughout.
func TestConnReadBufferedReportsNothingWhileFramed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		command byte
	}{
		{"stream that stays framed", commandPaddingContinue},
		{"stream that ends the padding", commandPaddingEnd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wire bytes.Buffer
			rbFrame(&wire, rbUUID, commandPaddingContinue, []byte("first"), nil)
			rbFrame(&wire, nil, tc.command, []byte("sec-"), nil)
			rbFrame(&wire, nil, tc.command, []byte("ond"), nil)
			overlay := &rbScript{script: bytes.Clone(wire.Bytes())}
			underlay := &rbScript{script: []byte("underlay")}
			vc := rbVisionConn(overlay, underlay, "tlsbuffer", "ciphertext-in-progress")
			buf := make([]byte, 16)

			rbCheckBuffered(t, "before the first Read", vc, 0)
			if got := rbRead(t, vc, buf); string(buf[:got]) != "first" {
				t.Fatalf("first Read = %q, want first", buf[:got])
			}
			rbCheckBuffered(t, "after the first frame", vc, 0)
			if got := rbRead(t, vc, buf[:4]); string(buf[:got]) != "sec-" {
				t.Fatalf("second Read = %q, want sec-", buf[:got])
			}
			// The command of the last frames is parsed by now, but these
			// streams never enter pass-through mode.
			rbCheckBuffered(t, "after the padding command took effect", vc, 0)
		})
	}
}

func TestConnReadBufferedCountsTlsBuffersAfterDirectHandoff(t *testing.T) {
	var wire bytes.Buffer
	rbFrame(&wire, rbUUID, commandPaddingContinue, nil, []byte{7, 8})
	rbFrame(&wire, nil, commandPaddingDirect, []byte("framed"), []byte{9})
	overlay := &rbScript{script: bytes.Clone(wire.Bytes())}
	underlay := &rbScript{script: []byte("underlay")}
	vc := rbVisionConn(overlay, underlay, "tlsbuffer", "rawbuffer")
	buf := make([]byte, 64)
	var got []byte

	// The direct frame is not parsed yet: input and rawInput are still TLS
	// state the framing path reads through, so neither counts.
	rbCheckBuffered(t, "before the first Read", vc, 0)
	if overlay.reads != 0 || underlay.reads != 0 {
		t.Fatalf("ReadBuffered touched a conn: overlay reads = %d, underlay reads = %d", overlay.reads, underlay.reads)
	}

	got = append(got, buf[:rbRead(t, vc, buf[:4])]...)
	if string(got) != "fram" {
		t.Fatalf("first Read = %q, want fram", got)
	}
	reads := overlay.reads
	overlay.frozen = true
	// The direct frame still has content pending, so its frame bytes must be
	// read before the TLS buffers this conn holds become the next Read.
	rbCheckBuffered(t, "after 4 of the framed content", vc, 0)
	if overlay.reads != reads {
		t.Fatalf("ReadBuffered read the overlay: reads = %d, want %d", overlay.reads, reads)
	}
	overlay.frozen = false

	// Finish the frame's content and skip its padding; the TLS buffers stay
	// pending throughout.
	overlay.frozen = false
	got = append(got, buf[:rbRead(t, vc, buf[:3])]...)
	if string(got) != "framed" {
		t.Fatalf("after the frame content = %q, want framed", got)
	}
	// Its trailing padding is still pending.
	rbCheckBuffered(t, "after the frame content", vc, 0)

	// A zero-length Read steps over the frame's trailing padding (one
	// overlay read) without drawing from the TLS buffers, so the hint is
	// unchanged and everything it counts is now served from memory.
	reads = overlay.reads
	if n, err := vc.Read(buf[:0]); n != 0 || err != nil {
		t.Fatalf("zero-length Read = %d, %v, want 0, nil", n, err)
	}
	if overlay.reads != reads+1 {
		t.Fatalf("zero-length Read: overlay reads = %d, want %d (the padding byte only)", overlay.reads, reads+1)
	}
	rbCheckBuffered(t, "after the frame padding", vc, len("tlsbuffer")+len("rawbuffer"))

	overlay.frozen = true
	underlay.frozen = true
	reads = overlay.reads
	got = append(got, buf[:rbRead(t, vc, buf[:vc.ReadBuffered()])]...)
	if string(got) != "framedtlsbufferrawbuffer" {
		t.Fatalf("after draining the TLS buffers = %q", got)
	}
	if overlay.reads != reads || underlay.reads != 0 {
		t.Fatalf("draining the TLS buffers touched a conn: overlay reads = %d, underlay reads = %d", overlay.reads, underlay.reads)
	}
	rbCheckBuffered(t, "after the TLS buffers are drained", vc, 0)
	underlay.frozen = false

	// Reads now go direct; the raw underlay is a plain conn with no
	// userspace buffer of its own, so it contributes nothing to the hint.
	got = append(got, buf[:rbRead(t, vc, buf[:len("underlay")])]...)
	if string(got) != "framedtlsbufferrawbufferunderlay" {
		t.Fatalf("after the direct read = %q", got)
	}
	if underlay.reads != 1 {
		t.Fatalf("direct Read: underlay reads = %d, want 1", underlay.reads)
	}
	if !vc.reader.directRead {
		t.Fatal("reads did not switch to the raw underlay")
	}
	rbCheckBuffered(t, "after the direct read", vc, 0)
	if n, err := vc.Read(buf[:1]); n != 0 || err != io.EOF {
		t.Fatalf("Read past the end = %d, %v, want 0, EOF", n, err)
	}
}

// TestConnReadBufferedCountsOnlyOwnTlsBuffersAfterDirectFrame pins the
// layer-local contract with a bufio reader under the VLESS overlay: while the
// direct frame's content/padding is pending, and while the conn's own TLS
// buffers are pending, bytes buffered below are never added. Only the conn's
// own input/rawInput count, and once reads go direct the raw underlay is the
// source.
func TestConnReadBufferedCountsOnlyOwnTlsBuffersAfterDirectFrame(t *testing.T) {
	var wire bytes.Buffer
	rbFrame(&wire, rbUUID, commandPaddingContinue, nil, []byte{7, 8})
	rbFrame(&wire, nil, commandPaddingDirect, []byte("framed"), []byte{9})
	wire.WriteString("tail")
	under := &rbScript{script: wire.Bytes()}
	buffered := netproxy.ForceBufferedReaderConn(under, 32<<10)
	underlay := &rbScript{script: []byte("underlay")}
	vc := rbVisionConn(buffered, underlay, "tlsbuffer", "rawbuffer")
	buf := make([]byte, 64)
	var got []byte

	got = append(got, buf[:rbRead(t, vc, buf[:4])]...)
	if under.reads != 1 {
		t.Fatalf("first Read: underlay reads = %d, want 1 (bufio pulled the stream)", under.reads)
	}
	if buffered.ReadBuffered() == 0 {
		t.Fatal("bufio layer reports nothing buffered; the test needs bytes queued below")
	}
	rbCheckBuffered(t, "while the direct frame content is pending", vc, 0)

	got = append(got, buf[:rbRead(t, vc, buf[:3])]...)
	if string(got) != "framed" {
		t.Fatalf("after the frame content = %q, want framed", got)
	}
	rbCheckBuffered(t, "while the direct frame padding is pending", vc, 0)

	if n, err := vc.Read(buf[:0]); n != 0 || err != nil {
		t.Fatalf("zero-length Read = %d, %v, want 0, nil", n, err)
	}
	own := len("tlsbuffer") + len("rawbuffer")
	rbCheckBuffered(t, "with the conn's own TLS buffers pending", vc, own)

	under.frozen = true
	reads := under.reads
	got = append(got, buf[:rbRead(t, vc, buf[:vc.ReadBuffered()])]...)
	if string(got) != "framedtlsbufferrawbuffer" {
		t.Fatalf("after draining own buffers = %q", got)
	}
	if under.reads != reads {
		t.Fatalf("draining own buffers read the overlay: reads = %d, want %d", under.reads, reads)
	}
	rbCheckBuffered(t, "after draining own buffers", vc, 0)
	if buffered.ReadBuffered() == 0 {
		t.Fatal("bufio layer reports nothing buffered; trailing bytes should be queued")
	}

	got = append(got, buf[:rbRead(t, vc, buf[:len("underlay")])]...)
	if string(got) != "framedtlsbufferrawbufferunderlay" {
		t.Fatalf("after the direct read = %q", got)
	}
	if under.reads != 1 || underlay.reads != 1 {
		t.Fatalf("direct read: overlay reads = %d, underlay reads = %d; want 1, 1", under.reads, underlay.reads)
	}
	if !vc.reader.directRead {
		t.Fatal("reads did not switch to the raw underlay")
	}
}

// TestConnReadBufferedStopsFramingAndForwardsOverlayAfterHandoff covers the
// commandPaddingEnd handoff: while the end frame's content/padding is still
// being read the layer remains framed and reports zero, even with bytes
// buffered in the overlay; once the handoff has switched to pass-through,
// the overlay's buffered bytes are forwarded.
func TestConnReadBufferedStopsFramingAndForwardsOverlayAfterHandoff(t *testing.T) {
	var wire bytes.Buffer
	rbFrame(&wire, rbUUID, commandPaddingContinue, nil, []byte{7, 8})
	rbFrame(&wire, nil, commandPaddingEnd, []byte("framed"), []byte{9})
	wire.WriteString("overlay")
	under := &rbScript{script: wire.Bytes()}
	buffered := netproxy.ForceBufferedReaderConn(under, 32<<10)
	vc := rbVisionConn(buffered, nil, "", "")
	buf := make([]byte, 64)
	var got []byte

	rbCheckBuffered(t, "before the first Read", vc, 0)
	got = append(got, buf[:rbRead(t, vc, buf[:3])]...)
	if under.reads != 1 {
		t.Fatalf("first Read: underlay reads = %d, want 1 (bufio pulled the stream)", under.reads)
	}
	if buffered.ReadBuffered() == 0 {
		t.Fatal("bufio layer reports nothing buffered; the test needs bytes queued below")
	}
	rbCheckBuffered(t, "while the end frame content is pending", vc, 0)

	got = append(got, buf[:rbRead(t, vc, buf[:3])]...)
	if string(got) != "framed" {
		t.Fatalf("after the end frame content = %q, want framed", got)
	}
	rbCheckBuffered(t, "while the end frame padding is pending", vc, 0)

	// This Read consumes the trailing padding, switches to pass-through, and
	// returns the first pass-through bytes from the overlay buffer.
	got = append(got, buf[:rbRead(t, vc, buf[:4])]...)
	if string(got) != "framedover" {
		t.Fatalf("after the handoff read = %q, want framedover", got)
	}
	if buffered.ReadBuffered() == 0 {
		t.Fatal("bufio layer reports nothing buffered after the handoff")
	}
	if got, want := vc.ReadBuffered(), buffered.ReadBuffered(); got != want {
		t.Fatalf("ReadBuffered() after the handoff = %d, want the overlay's %d", got, want)
	}

	under.frozen = true
	for vc.ReadBuffered() > 0 {
		n := min(4, vc.ReadBuffered())
		got = append(got, buf[:rbRead(t, vc, buf[:n])]...)
	}
	if string(got) != "framedoverlay" {
		t.Fatalf("relayed %q while the hint stayed positive, want framedoverlay", got)
	}
	rbCheckBuffered(t, "after the relay loop", vc, 0)
	if under.reads != 1 {
		t.Fatalf("relay loop read the underlay: reads = %d, want 1", under.reads)
	}
}

// TestConnReadBufferedDoesNotWaitBehindInFlightRead parks a Read in the
// overlay (which holds muRead for its whole duration) and requires
// ReadBuffered to return at all, and to return zero: an observational probe
// that blocked on the reader would hang the caller instead of hinting it.
func TestConnReadBufferedDoesNotWaitBehindInFlightRead(t *testing.T) {
	var wire bytes.Buffer
	rbFrame(&wire, rbUUID, commandPaddingContinue, nil, nil)
	overlay := newRbParkScript(wire.Bytes())
	vc := rbVisionConn(overlay, nil, "tlsbuffer", "rawbuffer")
	buf := make([]byte, 64)

	done := make(chan error, 1)
	go func() {
		n, err := vc.Read(buf[:4])
		if err == nil && n != 4 {
			err = io.ErrUnexpectedEOF
		}
		done <- err
	}()
	select {
	case <-overlay.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the reader never parked in the overlay")
	}

	hint := make(chan int, 1)
	go func() { hint <- vc.ReadBuffered() }()
	select {
	case n := <-hint:
		if n != 0 {
			t.Fatalf("ReadBuffered() during an in-flight Read = %d, want 0", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadBuffered blocked behind the in-flight Read")
	}

	close(overlay.release)
	select {
	case err := <-done:
		if err != io.EOF {
			t.Fatalf("parked Read = %v, want EOF", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("parked Read never returned")
	}
	// This stream never reached the handoff, so it stays framed and reports
	// nothing even though input and rawInput hold bytes.
	rbCheckBuffered(t, "after the parked Read returned", vc, 0)
}
