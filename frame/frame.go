// Package frame defines Mist v1 records inside an authenticated byte stream.
package frame

import (
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const (
	Version          = 1
	Header           = 24
	MaxData          = 16 << 10
	MaxPacket        = 2048
	MaxAddress       = 260
	MaxSettings      = 512
	Optional    Kind = 0x80
)

type Kind byte

const (
	Start Kind = 1 + iota
	Resume
	Welcome
	Reject
	Open
	Opened
	Data
	Ack
	Fin
	Reset
	Closed
	Ping
	Pong
	Packet
	Bye
	Window // requires window-v1 on this path
)
const (
	Refused uint64 = iota + 1
	Capacity
	Expired
	Protocol
	Canceled
	OriginLost
)

type Record struct {
	Kind       Kind
	Epoch, Pos uint64
	ID         uint32
	Body       []byte
}

var ErrFrame = errors.New("mist: invalid record")

// ErrNumericHost marks ambiguous IPv4 spellings. An older client can
// send one in an otherwise valid OPEN. Refuse that stream in isolation.
var ErrNumericHost = errors.New("mist: ambiguous numeric host")

// The zero codec is strict v1. Settings is enabled only for the handshake
// after transport opt-in. Extensions is enabled only after a valid WELCOME.
type Codec struct {
	Settings, Extensions bool
}

// Check the operation and length before allocating or reading a body.
func (c Codec) valid(r Record, n int) bool {
	if r.Epoch == 0 || n < 0 || n > MaxData {
		return false
	}
	if r.Kind >= Optional {
		return c.Extensions
	}
	if r.ID == 0 {
		switch r.Kind {
		case Start, Resume:
			return r.Pos == 0 && (n == 32 || c.Settings && n > 32 && n <= 32+MaxSettings)
		case Welcome:
			return r.Pos == 0 && (n == 0 || c.Settings && n <= MaxSettings)
		case Bye:
			return n == 0 && r.Pos == 0
		case Ping, Pong:
			return n == 0
		case Reject:
			return n == 0 && r.Pos > 0 && r.Pos <= OriginLost
		}
		return false
	}
	switch r.Kind {
	case Open:
		return n >= 4 && n <= 1+MaxAddress && r.Pos == 0
	case Opened, Closed:
		return n == 0 && r.Pos == 0
	case Reset:
		return n == 0 && r.Pos > 0 && r.Pos <= OriginLost
	case Data:
		return n > 0 && r.Pos <= math.MaxUint64-uint64(n)
	case Ack, Fin:
		return n == 0
	case Window:
		return n == 0 && r.Pos != 0
	case Packet:
		return n <= MaxPacket && r.Pos != 0
	}
	return false
}

var be = binary.BigEndian

func Read(in io.Reader) (Record, error) {
	return Codec{}.Read(in)
}

func (c Codec) Read(in io.Reader) (Record, error) {
	var h [Header]byte
	return c.read(in, h[:], nil)
}

func (c Codec) read(in io.Reader, h []byte, scratch *[]byte) (Record, error) {
	if _, e := io.ReadFull(in, h); e != nil {
		return Record{}, e
	}
	r := Record{Kind: Kind(h[1]), ID: be.Uint32(h[4:8]), Epoch: be.Uint64(h[8:16]), Pos: be.Uint64(h[16:24])}
	n := int(be.Uint16(h[2:4]))
	if h[0] != Version || !c.valid(r, n) {
		return Record{}, ErrFrame
	}
	// Return the header so the session still verifies the path epoch.
	if r.Kind >= Optional {
		_, err := io.CopyN(io.Discard, in, int64(n))
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return r, err
	}
	if n != 0 {
		if r.Kind == Data && scratch != nil {
			*scratch = grow(*scratch, n, MaxData)
			r.Body = (*scratch)[:n:n]
		} else {
			r.Body = make([]byte, n)
		}
		if _, e := io.ReadFull(in, r.Body); e != nil {
			return Record{}, e
		}
	}
	return r, nil
}
func Write(out io.Writer, r Record) error {
	return Codec{}.Write(out, r)
}

func (c Codec) Write(out io.Writer, r Record) error {
	if !c.valid(r, len(r.Body)) {
		return ErrFrame
	}
	b := make([]byte, Header+len(r.Body))
	encode(b, r)
	return writeFull(out, b)
}

func encode(b []byte, r Record) {
	b[0] = Version
	b[1] = byte(r.Kind)
	be.PutUint16(b[2:], uint16(len(r.Body)))
	be.PutUint32(b[4:], r.ID)
	be.PutUint64(b[8:], r.Epoch)
	be.PutUint64(b[16:], r.Pos)
	copy(b[Header:], r.Body)
}

func writeFull(out io.Writer, b []byte) error {
	n, e := out.Write(b)
	if e == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return e
}

// Target represents a connected TCP or UDP endpoint. Policy belongs to the exit.
func Target(network, addr string) ([]byte, error) {
	var tag byte
	switch network {
	case "tcp":
		tag = 1
	case "udp":
		tag = 2
	default:
		return nil, ErrFrame
	}
	if len(addr) > MaxAddress {
		return nil, ErrFrame
	}
	host, port, e := net.SplitHostPort(addr)
	if e != nil || len(host) == 0 || len(host) > 253 || net.JoinHostPort(host, port) != addr {
		return nil, ErrFrame
	}
	p, e := strconv.ParseUint(port, 10, 16)
	if e != nil || p == 0 || strconv.FormatUint(p, 10) != port {
		return nil, ErrFrame
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		if ip.Zone() != "" {
			return nil, ErrFrame
		}
	} else {
		for _, part := range strings.Split(host, ".") {
			if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
				return nil, ErrFrame
			}
			for _, c := range part {
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
					return nil, ErrFrame
				}
			}
		}
		// Native resolvers may interpret shortened, octal or hexadecimal
		// IPv4 as an address. Only the IP parser above can admit a literal.
		last := host[strings.LastIndexByte(host, '.')+1:]
		if strings.Trim(last, "0123456789") == "" ||
			len(last) > 2 && (last[:2] == "0x" || last[:2] == "0X") &&
				strings.Trim(last[2:], "0123456789abcdefABCDEF") == "" {
			return nil, ErrNumericHost
		}
	}
	return append([]byte{tag}, addr...), nil
}
func ParseTarget(b []byte) (string, string, error) {
	if len(b) < 2 || b[0] < 1 || b[0] > 2 {
		return "", "", ErrFrame
	}
	n := []string{"tcp", "udp"}[b[0]-1]
	a := string(b[1:])
	_, e := Target(n, a)
	return n, a, e
}
