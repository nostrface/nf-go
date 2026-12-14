package nostr

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// RelayPool is a minimal NIP-01 relay-pool client (PRD §4/§5.2), mirroring
// packages/core/src/relay.ts: connects to N relays over WebSocket, publishes
// signed events (["EVENT"]) and runs queries (["REQ"]) collecting and
// signature-verifying responses.
//
// Deliberately minimal — no NIP-13/WoS, no auto-reconnect; enough for the
// MVP client and the local relay in server/relay.

// DefaultTimeoutMs is the per-relay/per-query timeout the CLI passes at every
// RelayPool call site (timeoutMs: 8000 in apps/cli, e.g. search.ts:35).
const DefaultTimeoutMs = 8000

// PublishResult is the outcome of publishing an event to the pool.
type PublishResult struct {
	Accepted    bool     `json:"accepted"`
	AcceptedBy  []string `json:"acceptedBy"`
	RejectedBy  []string `json:"rejectedBy"`
}

type pendingQuery struct {
	mu         sync.Mutex
	subID      string
	events     []*Event
	eoseCount  int
	relayCount int
	done       chan struct{}
}

type publishWaiter struct {
	mu       sync.Mutex
	accepted map[string]bool
	rejected map[string]bool
	done     chan struct{}
	res      PublishResult
}

// RelayPool is a pool of NIP-01 websocket relay connections.
type RelayPool struct {
	relayUrls []string
	timeoutMs  int

	mu        sync.Mutex
	sockets   map[string]*websocket.Conn
	queries   map[string]*pendingQuery
	publishes map[string]*publishWaiter
	closed    bool
}

// NewRelayPool creates a pool for the given relay URLs. timeoutMs <= 0
// selects DefaultTimeoutMs (8000ms, the CLI default.
func NewRelayPool(relayUrls []string, timeoutMs int) *RelayPool {
	if timeoutMs <= 0 {
		timeoutMs = DefaultTimeoutMs
	}
	return &RelayPool{
		relayUrls: relayUrls,
		timeoutMs: timeoutMs,
		sockets:   map[string]*websocket.Conn{},
		queries:   map[string]*pendingQuery{},
		publishes:  map[string]*publishWaiter{},
	}
}

// RelayURLs returns the configured relay URLs.
func (p *RelayPool) RelayURLs() []string { return p.relayUrls }

// ConnectedRelays returns URLs of currently connected relays.
func (p *RelayPool) ConnectedRelays() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.sockets))
	for u := range p.sockets {
		out = append(out, u)
	}
	return out
}

// Connect connects to every configured relay. It returns an error (after
// closing whatever connected) if any relay fails, mirroring the TS
// Promise.all semantics.
func (p *RelayPool) Connect() error {
	timeout := time.Duration(p.timeoutMs) * time.Millisecond
	for _, url := range p.relayUrls {
		dialer := websocket.Dialer{HandshakeTimeout: timeout}
		conn, resp, err := dialer.Dial(url, nil)
		if err != nil {
			if resp != nil {
				err = fmt.Errorf("relay connect failed (%s): %w", resp.Status, err)
			} else {
				err = fmt.Errorf("relay connect timeout: %s", url)
			}
			p.Close()
			return err
		}
		p.mu.Lock()
		p.sockets[url] = conn
		p.mu.Unlock()
		go p.readLoop(url, conn)
	}
	return nil
}

func (p *RelayPool) readLoop(url string, conn *websocket.Conn) {
	defer func() {
		p.mu.Lock()
		if p.sockets[url] == conn {
			delete(p.sockets, url)
		}
		p.mu.Unlock()
		conn.Close()
	}()
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		p.handleMessage(url, data)
	}
}

func (p *RelayPool) handleMessage(url string, data []byte) {
	var msg []any
	if err := json.Unmarshal(data, &msg); err != nil {
		return
	}
	if len(msg) < 2 {
		return
	}
	typ, ok := msg[0].(string)
	if !ok {
		return
	}
	switch typ {
	case "EVENT":
		if len(msg) < 3 {
			return
		}
		subID, ok := msg[1].(string)
		if !ok {
			return
		}
		raw, err := json.Marshal(msg[2])
		if err != nil {
			return
		}
		var ev Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			return
		}
		p.mu.Lock()
		q := p.queries[subID]
		p.mu.Unlock()
		if q != nil && VerifyEvent(&ev) {
			q.mu.Lock()
			q.events = append(q.events, &ev)
			q.mu.Unlock()
		}
	case "EOSE":
		subID, ok := msg[1].(string)
		if !ok {
			return
		}
		p.mu.Lock()
		q := p.queries[subID]
		if q != nil {
			q.eoseCount++
			if q.eoseCount >= q.relayCount {
				delete(p.queries, subID)
				close(q.done)
			}
		}
		p.mu.Unlock()
	case "OK":
		if len(msg) < 3 {
			return
		}
		id, ok := msg[1].(string)
		if !ok {
			return
		}
		accepted, ok := msg[2].(bool)
		if !ok {
			return
		}
		p.mu.Lock()
		w := p.publishes[id]
		if w != nil {
			if accepted {
				w.accepted[url] = true
			} else {
				w.rejected[url] = true
			}
			if len(w.accepted)+len(w.rejected) >= len(p.sockets) {
				delete(p.publishes, id)
				w.res = PublishResult{
					Accepted:   len(w.accepted) > 0,
					AcceptedBy: keysOf(w.accepted),
					RejectedBy: keysOf(w.rejected),
				}
				close(w.done)
			}
		}
		p.mu.Unlock()
		// NOTICE / CLOSED ignored for MVP
	}
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Publish sends a signed event to every connected relay and resolves once
// every relay answered OK (or the timeout elapses). With no connections it
// returns the zero result, mirroring the TS client.
func (p *RelayPool) Publish(ev *Event) (PublishResult, error) {
	p.mu.Lock()
	if p.closed || len(p.sockets) == 0 {
		p.mu.Unlock()
		return PublishResult{}, nil
	}
	w := &publishWaiter{
		accepted: map[string]bool{},
		rejected: map[string]bool{},
		done:     make(chan struct{}),
	}
	p.publishes[ev.ID] = w
	type relayConn struct {
		url  string
		conn *websocket.Conn
	}
	conns := make([]relayConn, 0, len(p.sockets))
	for u, c := range p.sockets {
		conns = append(conns, relayConn{u, c})
	}
	p.mu.Unlock()

	payload, err := MarshalJSONEvent(ev)
	if err != nil {
		return PublishResult{}, err
	}
	var buf bytes.Buffer
	buf.WriteString(`["EVENT",`)
	buf.Write(payload)
	buf.WriteByte(']')
	for _, rc := range conns {
		if err := rc.conn.WriteMessage(websocket.TextMessage, buf.Bytes()); err != nil {
			// relay died mid-publish; treat as rejected by that relay
			p.mu.Lock()
			if p.publishes[ev.ID] == w {
				w.rejected[rc.url] = true
			}
			p.mu.Unlock()
		}
	}

	timer := time.NewTimer(time.Duration(p.timeoutMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-w.done:
		return w.res, nil
	case <-timer.C:
		p.mu.Lock()
		if p.publishes[ev.ID] == w {
			delete(p.publishes, ev.ID)
		}
		res := PublishResult{
			Accepted:   len(w.accepted) > 0,
			AcceptedBy: keysOf(w.accepted),
			RejectedBy: keysOf(w.rejected),
		}
		p.mu.Unlock()
		return res, nil
	}
}

// Query sends a REQ filter to every connected relay and returns the
// signature-verified events collected until every relay sent EOSE or the
// timeout elapsed (whatever arrived by then is returned, as in the TS client).
func (p *RelayPool) Query(filter map[string]any) ([]*Event, error) {
	p.mu.Lock()
	if p.closed || len(p.sockets) == 0 {
		p.mu.Unlock()
		return nil, nil
	}
	subID := "sub-" + randomID()
	q := &pendingQuery{
		subID:      subID,
		eoseCount:  0,
		relayCount: len(p.sockets),
		done:       make(chan struct{}),
	}
	p.queries[subID] = q
	conns := make([]*websocket.Conn, 0, len(p.sockets))
	for _, c := range p.sockets {
		conns = append(conns, c)
	}
	payload, err := json.Marshal([]any{"REQ", subID, filter})
	if err != nil {
		delete(p.queries, subID)
		p.mu.Unlock()
		return nil, err
	}
	for _, c := range conns {
		if err := c.WriteMessage(websocket.TextMessage, payload); err != nil {
			delete(p.queries, subID)
			p.mu.Unlock()
			return nil, err
		}
	}
	p.mu.Unlock()

	timer := time.NewTimer(time.Duration(p.timeoutMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-q.done:
	case <-timer.C:
		p.mu.Lock()
		if p.queries[subID] == q {
			delete(p.queries, subID)
		}
		p.mu.Unlock()
	}
	q.mu.Lock()
	events := q.events
	q.mu.Unlock()
	return events, nil
}

// Close terminates all relay connections.
func (p *RelayPool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	for _, c := range p.sockets {
		_ = c.Close()
	}
	p.sockets = map[string]*websocket.Conn{}
	for _, q := range p.queries {
		select {
		case <-q.done:
		default:
			close(q.done)
		}
	}
	p.queries = map[string]*pendingQuery{}
	for _, w := range p.publishes {
		select {
		case <-w.done:
		default:
			close(w.done)
		}
	}
	p.publishes = map[string]*publishWaiter{}
	p.mu.Unlock()
}

func randomID() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(b)
}