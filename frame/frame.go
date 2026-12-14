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
	Version    = 1
	Header     = 24
	MaxData    = 16 << 10
	MaxPacket  = 2048
	MaxAddress = 260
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

// Check the operation and length before allocating or reading a body.
func (r Record) valid(n int) bool {
	if r.Epoch == 0 || n < 0 || n > MaxData {
		return false
	}
	if r.ID == 0 {
		switch r.Kind {
		case Start, Resume:
			return n == 32 && r.Pos == 0
		case Welcome, Bye:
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
	case Packet:
		return n <= MaxPacket && r.Pos != 0
	}
	return false
}

var be = binary.BigEndian

func Read(in io.Reader) (Record, error) {
	var h [Header]byte
	if _, e := io.ReadFull(in, h[:]); e != nil {
		return Record{}, e
	}
	r := Record{Kind: Kind(h[1]), ID: be.Uint32(h[4:8]), Epoch: be.Uint64(h[8:16]), Pos: be.Uint64(h[16:24])}
	n := int(be.Uint16(h[2:4]))
	if h[0] != Version || !r.valid(n) {
		return Record{}, ErrFrame
	}
	if n != 0 {
		r.Body = make([]byte, n)
		if _, e := io.ReadFull(in, r.Body); e != nil {
			return Record{}, e
		}
	}
	return r, nil
}
func Write(out io.Writer, r Record) error {
	if !r.valid(len(r.Body)) {
		return ErrFrame
	}
	b := make([]byte, Header+len(r.Body))
	b[0] = Version
	b[1] = byte(r.Kind)
	be.PutUint16(b[2:], uint16(len(r.Body)))
	be.PutUint32(b[4:], r.ID)
	be.PutUint64(b[8:], r.Epoch)
	be.PutUint64(b[16:], r.Pos)
	copy(b[Header:], r.Body)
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
