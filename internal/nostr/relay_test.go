package nostr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// fakeRelay is a minimal NIP-01 relay for tests: it answers REQ with a
// pre-canned signed event + EOSE, and EVENT with OK.
type fakeRelay struct {
	server   *httptest.Server
	event    *Event
	silent   bool // when true, never send EOSE (timeout test)
	upgrader websocket.Upgrader
}

func newFakeRelay(t *testing.T, event *Event, silent bool) *fakeRelay {
	fr := &fakeRelay{event: event, silent: silent}
	fr.upgrader = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	fr.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := fr.upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var msg []any
			if err := json.Unmarshal(data, &msg); err != nil || len(msg) < 2 {
				continue
			}
			typ, _ := msg[0].(string)
			switch typ {
			case "REQ":
				subID, _ := msg[1].(string)
				if fr.event != nil {
					raw, _ := MarshalJSONEvent(fr.event)
					resp, _ := json.Marshal([]any{"EVENT", subID, json.RawMessage(raw)})
					if err := conn.WriteMessage(websocket.TextMessage, resp); err != nil {
						return
					}
				}
				if !fr.silent {
					eose, _ := json.Marshal([]any{"EOSE", subID})
					if err := conn.WriteMessage(websocket.TextMessage, eose); err != nil {
						return
					}
				}
			case "EVENT":
				if len(msg) >= 2 {
					evMap, _ := msg[1].(map[string]any)
					id, _ := evMap["id"].(string)
					ok, _ := json.Marshal([]any{"OK", id, true, ""})
					if err := conn.WriteMessage(websocket.TextMessage, ok); err != nil {
						return
					}
				}
			}
		}
	}))
	return fr
}

func (fr *fakeRelay) url(t *testing.T) string {
	t.Helper()
	return "ws://" + strings.TrimPrefix(fr.server.URL, "http://") + "/"
}

func TestRelayPoolQueryReceivesVerifiedEvent(t *testing.T) {
	sk := fixedSecretKey()
	ev, err := CreateModelEvent(sampleInput(), sk)
	if err != nil {
		t.Fatalf("CreateModelEvent: %v", err)
	}
	fr := newFakeRelay(t, ev, false)
	defer fr.server.Close()

	pool := NewRelayPool([]string{fr.url(t)}, 3000)
	if err := pool.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer pool.Close()

	events, err := pool.Query(map[string]any{"kinds": []int{2003}})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("Query returned %d events, want 1", len(events))
	}
	if events[0].ID != ev.ID {
		t.Errorf("event id = %s, want %s", events[0].ID, ev.ID)
	}
	if !VerifyEvent(events[0]) {
		t.Error("received event failed signature verification")
	}
}

func TestRelayPoolPublishAccepted(t *testing.T) {
	sk := fixedSecretKey()
	ev, err := CreateModelEvent(sampleInput(), sk)
	if err != nil {
		t.Fatalf("CreateModelEvent: %v", err)
	}
	fr := newFakeRelay(t, nil, false)
	defer fr.server.Close()

	pool := NewRelayPool([]string{fr.url(t)}, 3000)
	if err := pool.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer pool.Close()

	res, err := pool.Publish(ev)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if !res.Accepted {
		t.Fatalf("publish not accepted: %+v", res)
	}
	if len(res.AcceptedBy) != 1 {
		t.Errorf("acceptedBy = %v, want 1 relay", res.AcceptedBy)
	}
	if len(res.RejectedBy) != 0 {
		t.Errorf("rejectedBy = %v, want empty", res.RejectedBy)
	}
}

func TestRelayPoolQueryTimeout(t *testing.T) {
	// Relay that accepts the REQ but never answers: Query must return within
	// the configured timeout with whatever arrived (nothing), not hang.
	fr := newFakeRelay(t, nil, true)
	defer fr.server.Close()

	pool := NewRelayPool([]string{fr.url(t)}, 300)
	if err := pool.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer pool.Close()

	start := time.Now()
	events, err := pool.Query(map[string]any{"kinds": []int{2003}})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(events) != 0 {
		t.Errorf("expected no events on silent relay, got %d", len(events))
	}
	if elapsed > 2*time.Second {
		t.Errorf("Query took %v, expected ~300ms timeout", elapsed)
	}
}

func TestRelayPoolDefaultTimeoutIs8000(t *testing.T) {
	pool := NewRelayPool([]string{"ws://127.0.0.1:1/"}, 0)
	if pool.timeoutMs != DefaultTimeoutMs || DefaultTimeoutMs != 8000 {
		t.Errorf("default timeout = %dms, want 8000ms", pool.timeoutMs)
	}
}

func TestRelayPoolConnectFailure(t *testing.T) {
	// Nothing listening on this port; Connect must fail (and not panic).
	pool := NewRelayPool([]string{"ws://127.0.0.1:1/"}, 500)
	err := pool.Connect()
	if err == nil {
		t.Fatal("Connect to dead relay unexpectedly succeeded")
	}
	pool.Close()
}

func TestRelayPoolMultiRelayFastEOSEDoesNotStallOnSlowSecondary(t *testing.T) {
	sk := fixedSecretKey()
	ev, err := CreateModelEvent(sampleInput(), sk)
	if err != nil {
		t.Fatalf("CreateModelEvent: %v", err)
	}
	fast := newFakeRelay(t, ev, false)
	defer fast.server.Close()
	slow := newFakeRelay(t, nil, true) // accepts WS + REQ, never sends EOSE
	defer slow.server.Close()

	pool := NewRelayPool([]string{fast.url(t), slow.url(t)}, 8000)
	if err := pool.Connect(); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer pool.Close()

	start := time.Now()
	events, err := pool.Query(map[string]any{"kinds": []int{2003}})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(events) != 1 || events[0].ID != ev.ID {
		t.Fatalf("got %d events, want 1 (%s)", len(events), ev.ID)
	}
	if elapsed > 4*time.Second {
		t.Errorf("Query stalled for %v on silent secondary relay; expected ~1.5s grace", elapsed)
	}
}

func TestRelayPoolPartialConnectSucceedsWithOneLiveRelay(t *testing.T) {
	sk := fixedSecretKey()
	ev, err := CreateModelEvent(sampleInput(), sk)
	if err != nil {
		t.Fatalf("CreateModelEvent: %v", err)
	}
	fast := newFakeRelay(t, ev, false)
	defer fast.server.Close()

	pool := NewRelayPool([]string{"ws://127.0.0.1:1/", fast.url(t)}, 3000)
	if err := pool.Connect(); err != nil {
		t.Fatalf("Connect should succeed when at least one relay is reachable: %v", err)
	}
	defer pool.Close()

	events, err := pool.Query(map[string]any{"kinds": []int{2003}})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
}