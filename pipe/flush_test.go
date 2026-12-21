package pipe

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mistgate/mist/frame"
)

type countedResponse struct {
	*httptest.ResponseRecorder
	flushes int
}

func (w *countedResponse) Flush() {
	w.flushes++
	w.ResponseRecorder.Flush()
}

// Exercise the same synchronous server stream.Write and ResponseController
// as Handler. Count application Flush calls, not HTTP/2 or TLS packets.
func TestFrameFlush(t *testing.T) {
	ack := frame.Record{Kind: frame.Ack, Epoch: 1, ID: 2, Pos: 10}
	window := frame.Record{Kind: frame.Window, Epoch: 1, ID: 2, Pos: 65536}
	data := frame.Record{Kind: frame.Data, Epoch: 1, ID: 2, Body: []byte("body")}
	bulk := data
	bulk.Body = bytes.Repeat([]byte{77}, frame.MaxData-frame.Header-9)
	ping := frame.Record{Kind: frame.Ping, Epoch: 1, Pos: 23}
	pong := frame.Record{Kind: frame.Pong, Epoch: 1, Pos: 23}
	packet := frame.Record{Kind: frame.Packet, Epoch: 1, ID: 6, Pos: 1, Body: []byte("hi")}
	for _, tc := range []struct {
		name    string
		items   []frame.Record
		flushes int
	}{
		{"idle", nil, 0},
		{"singleACK", []frame.Record{ack}, 1},
		{"credits", []frame.Record{ack, window}, 1},
		{"small", []frame.Record{ack, window, data}, 1},
		{"bulk", []frame.Record{ack, window, bulk}, 2},
		{"ping", []frame.Record{ack, ping}, 2},
		{"pong", []frame.Record{ack, pong}, 1},
		{"packet", []frame.Record{window, packet}, 1},
		{"bounded", []frame.Record{ack, ack, ack, ack, ack, ack, ack, ack, ack}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dst := &countedResponse{ResponseRecorder: httptest.NewRecorder()}
			s := &stream{ctx: t.Context(), writer: dst, ctrl: http.NewResponseController(dst)}
			var enc frame.Encoder
			var wanted bytes.Buffer
			for _, r := range tc.items {
				if err := frame.Write(&wanted, r); err != nil {
					t.Fatal(err)
				}
				if enc.Queue(r) {
					continue
				}
				if r.Kind == frame.Ping {
					if err := enc.Flush(s); err != nil {
						t.Fatal(err)
					}
				}
				if err := enc.Write(s, r); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(wanted.Bytes(), dst.Body.Bytes()) {
					t.Fatal("urgent or payload frame waited for a future write")
				}
			}
			if err := enc.Flush(s); err != nil {
				t.Fatal(err)
			}
			if err := enc.Flush(s); err != nil {
				t.Fatal(err)
			}
			if dst.flushes != tc.flushes || !bytes.Equal(dst.Body.Bytes(), wanted.Bytes()) {
				t.Fatalf("flushes=%d want=%d, wrote %d/%d bytes", dst.flushes, tc.flushes, dst.Body.Len(), wanted.Len())
			}
		})
	}
}

// One authenticated response with no subsequent server traffic. An ACK
// waiting indefinitely for a larger batch would deadlock this exchange.
func TestLoneACKHTTP2(t *testing.T) {
	hold := make(chan struct{})
	ack := frame.Record{Kind: frame.Ack, Epoch: 1, ID: 2, Pos: 1024}
	sent := make(chan error, 1)
	srv, ctx := endpoint(t, Handler(authorize, func(ctx context.Context, _ string, c io.ReadWriteCloser) {
		var enc frame.Encoder
		if !enc.Queue(ack) {
			sent <- frame.ErrFrame
			return
		}
		sent <- enc.Flush(c)
		select {
		case <-hold:
		case <-ctx.Done():
		}
	}))
	defer close(hold)
	client := open(t, srv, ctx)
	if err := await(t, sent); err != nil {
		t.Fatal(err)
	}
	got, err := frame.Read(client)
	if err != nil || got.Kind != ack.Kind || got.Epoch != ack.Epoch || got.ID != ack.ID || got.Pos != ack.Pos {
		t.Fatalf("ACK not delivered with open response: %+v %v", got, err)
	}
}
