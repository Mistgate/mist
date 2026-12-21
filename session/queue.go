package session

import (
	"bytes"
	"io"
	"sync"
	"time"

	"github.com/mistgate/mist/frame"
)

// Keep small messages cheap. Once a stream grows past this threshold the
// session lock must never cover a realloc/copy of a multi-MiB byte window.
// Pages are private to the queue until discarded. No borrowed views escape.
const (
	pageSize   = frame.MaxData
	smallLimit = 1024
	copyTurn   = 2 * pageSize
)

type bytePage [pageSize]byte

// Pool small stacks rather than every page in a burst. Each stack holds
// at most 4 MiB and can be dropped by the runtime when idle. sync.Pool does
// not guarantee a fixed number of stacks, so this is not a process limit.
// One borrower at a time owns a stack, never a queue or a page in use.
const cachedPages = 256

type pageCache struct {
	free [cachedPages]*bytePage
	n    int
}

func (c *pageCache) pop() *bytePage {
	if c.n == 0 {
		return nil
	}
	c.n--
	page := c.free[c.n]
	c.free[c.n] = nil
	return page
}

func (c *pageCache) push(page *bytePage) {
	if c.n < len(c.free) {
		c.free[c.n] = page
		c.n++
	}
}

var pageCaches = sync.Pool{New: func() any { return new(pageCache) }}

func takePage() *bytePage {
	c := pageCaches.Get().(*pageCache)
	p := c.pop()
	pageCaches.Put(c)
	if p == nil {
		return new(bytePage)
	}
	return p
}

func givePage(p *bytePage) {
	c := pageCaches.Get().(*pageCache)
	c.push(p)
	pageCaches.Put(c)
}

type byteQueue struct {
	small   bytes.Buffer
	blocks  []*bytePage
	head, n int
}

func (q *byteQueue) Len() int { return q.n }

func (q *byteQueue) Reset() {
	for _, p := range q.blocks {
		givePage(p)
	}
	*q = byteQueue{}
}

func (q *byteQueue) Write(data []byte) (int, error) {
	size := len(data)
	if len(q.blocks) == 0 {
		if q.n+size <= smallLimit {
			q.n += size
			return q.small.Write(data)
		}
		if q.n > 0 {
			page := takePage()
			copy(page[:], q.small.Bytes())
			q.blocks = append(q.blocks, page)
		}
		q.small.Reset()
	}
	for len(data) != 0 {
		pos := (q.head + q.n) % pageSize
		if pos == 0 {
			q.blocks = append(q.blocks, takePage())
		}
		count := copy(q.blocks[len(q.blocks)-1][pos:], data)
		q.n += count
		data = data[count:]
	}
	return size, nil
}

// Copy only the requested range, including at a replay offset after RESUME.
func (q *byteQueue) copyAt(dst []byte, off int) {
	if off < 0 || off > q.n || len(dst) > q.n-off {
		panic("mist: invalid queue range")
	}
	if len(q.blocks) == 0 {
		copy(dst, q.small.Bytes()[off:])
		return
	}
	pos := q.head + off
	for len(dst) != 0 {
		n := copy(dst, q.blocks[pos/pageSize][pos%pageSize:])
		pos += n
		dst = dst[n:]
	}
}

func (q *byteQueue) discard(n int) {
	if n < 0 || n > q.n {
		panic("mist: invalid queue discard")
	}
	q.n -= n
	if len(q.blocks) == 0 {
		q.small.Next(n)
		return
	}
	q.head += n
	for len(q.blocks) != 0 && (q.head >= pageSize || q.n == 0) {
		givePage(q.blocks[0])
		q.blocks[0] = nil
		q.blocks = q.blocks[1:]
		q.head -= pageSize
	}
	if q.n == 0 {
		q.head = 0
	}
}

func (q *byteQueue) Read(dst []byte) (int, error) {
	if q.n == 0 {
		return 0, io.EOF
	}
	n := min(len(dst), q.n, copyTurn)
	q.copyAt(dst[:n], 0)
	q.discard(n)
	return n, nil
}

// Bound local queue residence at each end. A datagram already written
// to the ordered transport cannot be overtaken.
const packetLifetime = 200 * time.Millisecond

type packet struct {
	body   []byte
	queued time.Time
}

func (s *state) expirePackets(q *[]packet, now time.Time) {
	for len(*q) > 0 && now.Sub((*q)[0].queued) >= packetLifetime {
		(*q)[0] = packet{}
		*q = (*q)[1:]
		s.drops++
	}
}
