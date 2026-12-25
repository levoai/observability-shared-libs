package ajp

import (
	"bytes"
	"testing"

	"github.com/levoai/observability-shared-libs/akinet"
	"github.com/levoai/observability-shared-libs/buffer_pool"
	"github.com/levoai/observability-shared-libs/memview"
)

func newTestFactories(t *testing.T) map[string]akinet.TCPParserFactory {
	t.Helper()
	pool, err := buffer_pool.MakeBufferPool(1024*1024, 4*1024)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]akinet.TCPParserFactory{
		"request":  NewAJPRequestParserFactory(pool),
		"response": NewAJPResponseParserFactory(pool),
	}
}

// Asking for more data makes the caller keep everything from discardFront on,
// so data that can't be AJP must be given up without waiting for the end of
// the connection.
func TestAJPFactoryAccepts_NotAJP_KeepsAtMostAPartialMarker(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		decision akinet.AcceptDecision
		discard  int64
	}{
		{"redis command", []byte("*2\r\n$3\r\nGET\r\n$5\r\nhello\r\n"), akinet.Reject, 24},
		{"tls record", []byte{0x17, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef}, akinet.Reject, 9},
		{"ascii marker inside text", []byte("name=ABCDEFGH;"), akinet.Reject, 14},
		{"binary marker with unknown type", []byte{0x12, 0x34, 0xff, 0xff, 0x63, 0x00}, akinet.Reject, 6},
		{"marker with zero length", []byte{0x12, 0x34, 0x00, 0x00, 0x02, 0x00}, akinet.Reject, 6},
		{"ends in half a binary marker", []byte{0x01, 0x02, 0x03, 0x12}, akinet.NeedMoreData, 3},
		{"ends in half an ascii marker", []byte("xyzA"), akinet.NeedMoreData, 3},
		{"marker without a type byte yet", []byte{0x01, 0x12, 0x34, 0x00, 0x20}, akinet.NeedMoreData, 1},
	}
	for name, factory := range newTestFactories(t) {
		for _, tc := range tests {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				decision, discard := factory.Accepts(memview.New(tc.input), false)
				if decision != tc.decision || discard != tc.discard {
					t.Errorf("got %v discard=%d, want %v discard=%d", decision, discard, tc.decision, tc.discard)
				}
			})
		}
	}
}

// Mimics the caller: bytes after discardFront are offered again together with
// the next packet, and a rejection drops them.
func TestAJPFactoryAccepts_BusyNonAJPConnection_DoesNotAccumulate(t *testing.T) {
	for name, factory := range newTestFactories(t) {
		for _, packet := range []string{"$5\r\nworld\r\n", "id=ABCDEFGH\r\n"} {
			t.Run(name+"/"+packet, func(t *testing.T) {
				var kept []byte
				for i := 0; i < 1000; i++ {
					kept = append(kept, packet...)
					decision, discard := factory.Accepts(memview.New(kept), false)
					switch decision {
					case akinet.Accept:
						t.Fatalf("accepted non-AJP data")
					case akinet.Reject:
						kept = nil
					default:
						kept = append([]byte(nil), kept[discard:]...)
					}
					if len(kept) > len(packet) {
						t.Fatalf("still holding %d bytes after %d packets", len(kept), i+1)
					}
				}
			})
		}
	}
}

// A message must be recognised wherever TCP happens to split it.
func TestAJPFactoryAccepts_MessageSplitAcrossPackets_Accepts(t *testing.T) {
	factories := newTestFactories(t)
	messages := map[string][]byte{
		"request":  buildForwardRequest(),
		"response": buildSendHeaders(),
	}
	for name, message := range messages {
		for _, magic := range ajpMagics {
			for _, prefix := range [][]byte{nil, []byte("junk")} {
				stream := append(append([]byte(nil), prefix...), setMagic(message, magic)...)
				for split := 1; split < len(stream); split++ {
					kept := append([]byte(nil), stream[:split]...)
					decision, discard := factories[name].Accepts(memview.New(kept), false)
					switch decision {
					case akinet.Accept:
						t.Fatalf("%s split at %d: accepted an incomplete message", name, split)
					case akinet.Reject:
						kept = nil
					default:
						kept = kept[discard:]
					}

					kept = append(append([]byte(nil), kept...), stream[split:]...)
					decision, discard = factories[name].Accepts(memview.New(kept), false)
					if decision != akinet.Accept {
						t.Fatalf("%s split at %d: got %v, want ACCEPT", name, split, decision)
					}
					if !bytes.Equal(kept[discard:], setMagic(message, magic)) {
						t.Fatalf("%s split at %d: message start not found", name, split)
					}
				}
			}
		}
	}
}
