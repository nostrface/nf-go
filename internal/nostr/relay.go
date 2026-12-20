package nostr

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/nostrface/nf-go/internal/netutil"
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

const (
	// connectGraceAfterFirst is how long Connect waits for slower secondary
	// relays after at least one relay has already connected.
	connectGraceAfterFirst = 1500 * time.Millisecond
	// maxSingleConnectTimeout caps each individual relay handshake so a dead
	// secondary relay never stalls startup for 30s+.
	maxSingleConnectTimeout = 10000 * time.Millisecond
	// queryGraceAfterFirstEOSE is how long Query waits for slower secondary
	// relays after the first relay responds with EOSE.
	queryGraceAfterFirstEOSE = 1500 * time.Millisecond
)

type pendingQuery struct {
	mu          sync.Mutex
	subID       string
	events      []*Event
	eoseCount   int
	relayCount  int
	firstEOSE   chan struct{}
	firstClosed bool
	done        chan struct{}
	doneClosed  bool
}

func (q *pendingQuery) markFirstEOSE() {
	if !q.firstClosed {
		q.firstClosed = true
		close(q.firstEOSE)
	}
}

func (q *pendingQuery) markDone() {
	if !q.doneClosed {
		q.doneClosed = true
		close(q.done)
	}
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

// Connect connects to configured relays in parallel. Once at least one relay
// connects, it waits at most connectGraceAfterFirst for slower secondary relays
// before returning nil so a stalled secondary relay never delays CLI queries.
// It returns an error only if zero relays connect.
func (p *RelayPool) Connect() error {
	if len(p.relayUrls) == 0 {
		return nil
	}
	timeout := time.Duration(p.timeoutMs) * time.Millisecond
	dialTimeout := timeout
	if dialTimeout > maxSingleConnectTimeout {
		dialTimeout = maxSingleConnectTimeout
	}

	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()

	type dialResult struct {
		url  string
		conn *websocket.Conn
		err  error
	}
	results := make(chan dialResult, len(p.relayUrls))

	for _, u := range p.relayUrls {
		relayURL := u
		go func() {
			dialer := netutil.NewWebSocketDialer(relayURL, dialTimeout)
			conn, resp, err := dialer.DialContext(ctx, relayURL, nil)
			if err != nil {
				if resp != nil {
					err = fmt.Errorf("relay connect failed (%s): %w", resp.Status, err)
				} else {
					err = fmt.Errorf("relay connect timeout: %s (%w)", relayURL, err)
				}
				results <- dialResult{url: relayURL, err: err}
				return
			}
			results <- dialResult{url: relayURL, conn: conn}
		}()
	}

	var firstErr error
	connected := 0
	pending := len(p.relayUrls)
	var graceTimer *time.Timer
	var graceCh <-chan time.Time

	for pending > 0 {
		select {
		case res := <-results:
			pending--
			if res.err != nil {
				if firstErr == nil {
					firstErr = res.err
				}
				continue
			}
			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				_ = res.conn.Close()
				continue
			}
			p.sockets[res.url] = res.conn
			p.mu.Unlock()
			go p.readLoop(res.url, res.conn)
			connected++
			if connected == 1 && pending > 0 {
				grace := connectGraceAfterFirst
				if grace > dialTimeout {
					grace = dialTimeout
				}
				graceTimer = time.NewTimer(grace)
				graceCh = graceTimer.C
			}
		case <-graceCh:
			// At least one relay is already up; cancel straggler dials and clean
			// up any late connection that raced with cancel().
			cancel()
			go func(rem int) {
				for i := 0; i < rem; i++ {
					r := <-results
					if r.conn != nil {
						_ = r.conn.Close()
					}
				}
			}(pending)
			pending = 0
		}
	}
	if graceTimer != nil {
		graceTimer.Stop()
	}

	if connected == 0 {
		p.Close()
		if firstErr != nil {
			return firstErr
		}
		return fmt.Errorf("failed to connect to any relay")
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
			q.markFirstEOSE()
			if q.eoseCount >= q.relayCount {
				delete(p.queries, subID)
				q.markDone()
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
		firstEOSE:  make(chan struct{}),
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
	sent := 0
	for _, c := range conns {
		if err := c.WriteMessage(websocket.TextMessage, payload); err == nil {
			sent++
		}
	}
	if sent == 0 {
		delete(p.queries, subID)
		p.mu.Unlock()
		return nil, fmt.Errorf("failed to send REQ to any connected relay")
	}
	q.relayCount = sent
	p.mu.Unlock()

	timer := time.NewTimer(time.Duration(p.timeoutMs) * time.Millisecond)
	defer timer.Stop()
	var graceTimer *time.Timer
	var graceCh <-chan time.Time
	firstEOSE := q.firstEOSE
waitLoop:
	for {
		select {
		case <-q.done:
			break waitLoop
		case <-firstEOSE:
			firstEOSE = nil
			if sent > 1 {
				grace := queryGraceAfterFirstEOSE
				if full := time.Duration(p.timeoutMs) * time.Millisecond; grace > full {
					grace = full
				}
				graceTimer = time.NewTimer(grace)
				graceCh = graceTimer.C
			}
		case <-graceCh:
			p.mu.Lock()
			if p.queries[subID] == q {
				delete(p.queries, subID)
			}
			p.mu.Unlock()
			break waitLoop
		case <-timer.C:
			p.mu.Lock()
			if p.queries[subID] == q {
				delete(p.queries, subID)
			}
			p.mu.Unlock()
			break waitLoop
		}
	}
	if graceTimer != nil {
		graceTimer.Stop()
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
		q.markDone()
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