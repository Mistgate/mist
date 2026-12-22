package session

import (
	"encoding/binary"
	"math/rand/v2"

	"github.com/mistgate/mist/frame"
)

const (
	// DefaultMaxStreams applies unless both sides ask for more. StreamLimit
	// remains the maximum for a peer without TLV support.
	DefaultMaxStreams = 64
	// MaxStreamLimit is the hard ceiling for the negotiated profile. The base
	// window does not shrink with it: guaranteed credit grows by 32 KiB per
	// direction with every stream above the default.
	MaxStreamLimit        = 256
	baseWindow            = StreamLimit * Window / DefaultMaxStreams
	capWindow      uint32 = 1
)

const (
	tagVersions uint16 = 1 + iota
	tagInitial
	tagMaximum
	tagStreams
	tagCaps
)

// A zero initial window denotes the original handshake. Its WINDOW support
// is path-local. For TLV sessions these values are fixed across all epochs.
type settings struct {
	initial, maximum, streams int
	caps                      uint32
}

func (p settings) extended() bool { return p.initial != 0 }

func (p settings) limit() int {
	if p.streams == 0 {
		return StreamLimit
	}
	return p.streams
}

func (p settings) replyLimit() int {
	// A legacy peer cannot know a smaller local admission cap. It can
	// still legitimately pipeline StreamLimit requests before any reply.
	if !p.extended() {
		return 2*StreamLimit + 4
	}
	return 2*p.limit() + 4
}

func (p settings) base() int {
	if !p.extended() {
		return Window
	}
	return p.initial
}

func (p settings) ceiling() int {
	if !p.extended() {
		return MaxWindow
	}
	return p.maximum
}

func localSettings(limit int, extended, window bool) settings {
	if limit <= 0 {
		limit = DefaultMaxStreams
	}
	if !extended {
		return settings{streams: min(limit, StreamLimit)}
	}
	p := settings{initial: baseWindow, maximum: baseWindow, streams: min(limit, MaxStreamLimit)}
	if window {
		p.caps, p.maximum = capWindow, MaxWindow
	}
	return p
}

func (p settings) intersect(peer settings) settings {
	p.streams = min(p.streams, peer.streams)
	p.initial = min(p.initial, peer.initial)
	p.maximum = min(p.maximum, peer.maximum)
	p.caps &= peer.caps
	if p.caps&capWindow == 0 {
		p.maximum = p.initial
	}
	return p
}

func (p settings) appendTo(b []byte) []byte {
	if !p.extended() {
		return b
	}
	be := binary.BigEndian
	put16 := func(tag, n uint16) {
		b = be.AppendUint16(b, tag)
		b = be.AppendUint16(b, 2)
		b = be.AppendUint16(b, n)
	}
	put32 := func(tag uint16, n uint32) {
		b = be.AppendUint16(b, tag)
		b = be.AppendUint16(b, 4)
		b = be.AppendUint32(b, n)
	}
	put16(tagVersions, frame.Version)
	put32(tagInitial, uint32(p.initial))
	put32(tagMaximum, uint32(p.maximum))
	put16(tagStreams, uint16(p.streams))
	put32(tagCaps, p.caps)
	// Exercise unknown-tag handling on every exchange, including RESUME.
	// The value has no security or session semantics.
	put32(uint16(0x21+31*rand.IntN(2048)), rand.Uint32())
	return b
}

// Decode the five mandatory singletons in any order. Unknown TLVs cannot
// allocate memory or affect the selection. Only an offer can list versions.
func parseSettings(b []byte, selection bool) (settings, error) {
	if len(b) > frame.MaxSettings {
		return settings{}, frame.ErrFrame
	}
	be := binary.BigEndian
	var p settings
	var seen uint16
	for len(b) != 0 {
		if len(b) < 4 {
			return settings{}, frame.ErrFrame
		}
		tag, n := be.Uint16(b), int(be.Uint16(b[2:]))
		b = b[4:]
		if n > len(b) {
			return settings{}, frame.ErrFrame
		}
		v := b[:n]
		b = b[n:]
		// Authentication TLVs are parsed exactly once, in the protected
		// handshake prefix. Never treat a duplicate as optional GREASE.
		if tag == tagToken || tag == tagProof {
			return settings{}, frame.ErrFrame
		}
		if tag < tagVersions || tag > tagCaps {
			continue
		}
		if seen&(1<<tag) != 0 {
			return settings{}, frame.ErrFrame
		}
		seen |= 1 << tag
		switch tag {
		case tagVersions:
			if n%2 != 0 || selection && n != 2 {
				return settings{}, frame.ErrFrame
			}
			found := false
			for i := 0; i < n; i += 2 {
				if be.Uint16(v[i:]) == frame.Version {
					found = true
				}
			}
			if !found {
				return settings{}, frame.ErrFrame
			}
		case tagStreams:
			if n != 2 {
				return settings{}, frame.ErrFrame
			}
			p.streams = int(be.Uint16(v))
		case tagInitial, tagMaximum, tagCaps:
			if n != 4 {
				return settings{}, frame.ErrFrame
			}
			value := be.Uint32(v)
			switch tag {
			case tagInitial:
				p.initial = int(value)
			case tagMaximum:
				p.maximum = int(value)
			case tagCaps:
				p.caps = value
			}
		}
	}
	const required = 1<<tagVersions | 1<<tagInitial | 1<<tagMaximum | 1<<tagStreams | 1<<tagCaps
	if seen != required || p.streams == 0 || p.initial < frame.MaxData || p.maximum < p.initial {
		return settings{}, frame.ErrFrame
	}
	return p, nil
}

func (l *link) selectSettings(limit int, kind frame.Kind, body []byte) error {
	l.params = localSettings(limit, len(body) != 0, l.window)
	if len(body) == 0 {
		return nil
	}
	offer, err := parseSettings(body, false)
	if err != nil {
		return err
	}
	l.params = l.params.intersect(offer)
	if kind == frame.Resume && l.params != offer {
		return frame.ErrFrame
	}
	l.window = l.params.caps&capWindow != 0
	return nil
}

func (l *link) confirmSettings(offer settings, b []byte, start bool) error {
	l.params = offer
	if !offer.extended() {
		if len(b) != 0 {
			return frame.ErrFrame
		}
		return nil
	}
	p, err := parseSettings(b, true)
	if err != nil || offer.intersect(p) != p || !start && p != offer {
		return frame.ErrFrame
	}
	l.params = p
	l.window = p.caps&capWindow != 0
	return nil
}
