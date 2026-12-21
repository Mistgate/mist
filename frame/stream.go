package frame

import "io"

// Decoder reuses one header and a bounded TCP payload buffer per reader.
// DATA is borrowed until the next Read. PACKET, OPEN and all other bodies
// have independent storage because the session may retain them. Like Codec,
// the zero value selects strict v1. Use one Decoder per read loop.
type Decoder struct {
	Codec
	header [Header]byte
	data   []byte
}

func (d *Decoder) Read(in io.Reader) (Record, error) {
	return d.Codec.read(in, d.header[:], &d.data)
}

// Encoder belongs to a single writer. After use it must not be copied.
// No buffers are shared between paths, even briefly during a handoff.
// The zero value selects strict v1.
type Encoder struct {
	Codec
	wire    []byte
	pending int
}

const (
	controlBatch = 8 * Header
	// Keep room for the HTTP/2 DATA header in a 16 KiB TLS record.
	coalesceLimit = MaxData - 9
)

// Grow geometrically and only on demand. A short packet or an idle path
// should not permanently reserve space for a maximum-length DATA frame.
func grow(b []byte, n, limit int) []byte {
	if n > len(b) {
		return make([]byte, max(n, min(limit, max(controlBatch, 2*len(b)))))
	}
	return b
}

func (e *Encoder) reserve(n int) []byte {
	if n > len(e.wire) {
		b := grow(e.wire, n, MaxData+controlBatch)
		copy(b, e.wire[:e.pending])
		e.wire = b
	}
	return e.wire[:n:n]
}

// DataBuffer reserves the body of the next DATA record. Copy the send
// queue into it while that queue is locked, then write the record after
// unlocking. The slice expires on the next Encoder operation other than
// Queue(DATA), which always returns false without touching the buffer.
// Invalid sizes return nil.
func (e *Encoder) DataBuffer(size int) []byte {
	if size < 0 || size > MaxData {
		return nil
	}
	start := e.pending + Header
	return e.reserve(start + size)[start:]
}

// Queue accepts up to seven valid ACK/WINDOW records. A false result means
// the caller should write the record immediately. Flush before waiting for
// work or starting a timed probe. Never wait for another record to batch.
func (e *Encoder) Queue(r Record) bool {
	if (r.Kind != Ack && r.Kind != Window) || e.pending >= controlBatch-Header || !e.valid(r, len(r.Body)) {
		return false
	}
	end := e.pending + Header
	encode(e.reserve(end)[e.pending:], r)
	e.pending = end
	return true
}

// Flush emits all queued records in one write. On any write error, abandon
// this path. Retrying even part of a frame can corrupt the byte stream.
func (e *Encoder) Flush(out io.Writer) error {
	n := e.pending
	if n == 0 {
		return nil
	}
	e.pending = 0
	return writeFull(out, e.wire[:n:n])
}

// Write sends r and preceding queued records without a timer. If a batch
// would split a full-sized TLS payload, send its controls separately.
func (e *Encoder) Write(out io.Writer, r Record) error {
	if !e.valid(r, len(r.Body)) {
		return ErrFrame
	}
	start := e.pending
	b := e.reserve(start + Header + len(r.Body))
	// When r.Body came from DataBuffer this copies a slice onto itself.
	encode(b[start:], r)
	e.pending = 0
	if start != 0 && len(b) > coalesceLimit {
		if err := writeFull(out, b[:start:start]); err != nil {
			return err
		}
		b = b[start:]
	}
	return writeFull(out, b)
}
