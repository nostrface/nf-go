package cmd

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/netutil"
)

func init() {
	cli.Hooks["doctor"] = runDoctor
}

type relayDiag struct {
	URL       string `json:"url"`
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latencyMs,omitempty"`
	Error     string `json:"error,omitempty"`
}

type trackerDiag struct {
	URL       string `json:"url"`
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latencyMs,omitempty"`
	Error     string `json:"error,omitempty"`
}

type portDiag struct {
	Port  int    `json:"port"`
	TCP   bool   `json:"tcp"`
	UDP   bool   `json:"udp"`
	Error string `json:"error,omitempty"`
}

type proxyDiag struct {
	NostrProxy string   `json:"nostrProxy,omitempty"`
	AllProxy   string   `json:"allProxy,omitempty"`
	HTTPProxy  string   `json:"httpProxy,omitempty"`
	HTTPSProxy string   `json:"httpsProxy,omitempty"`
	HFMirrors  []string `json:"hfMirrors,omitempty"`
}

func probeRelayWS(ctx context.Context, relayURL string, timeout time.Duration) relayDiag {
	start := time.Now()
	dialer := netutil.NewWebSocketDialer(relayURL, timeout)
	conn, resp, err := dialer.DialContext(ctx, relayURL, nil)
	if err != nil {
		msg := err.Error()
		if resp != nil {
			msg = fmt.Sprintf("HTTP %s: %v", resp.Status, err)
		}
		return relayDiag{URL: relayURL, OK: false, Error: msg}
	}
	_ = conn.Close()
	return relayDiag{
		URL:       relayURL,
		OK:        true,
		LatencyMs: time.Since(start).Milliseconds(),
	}
}

// probeUDPTracker performs a minimal BEP-15 UDP tracker connect handshake
// (16-byte request -> 16-byte response matching action=0 and transaction_id).
func probeUDPTracker(rawURL string, timeout time.Duration) trackerDiag {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "udp") || u.Host == "" {
		return trackerDiag{URL: rawURL, OK: false, Error: "non-UDP or invalid tracker URL"}
	}
	start := time.Now()
	conn, err := net.DialTimeout("udp", u.Host, timeout)
	if err != nil {
		return trackerDiag{URL: rawURL, OK: false, Error: err.Error()}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	txID := rand.Uint32()
	var req [16]byte
	binary.BigEndian.PutUint64(req[0:8], 0x41727101980) // BEP-15 protocol_id
	binary.BigEndian.PutUint32(req[8:12], 0)            // action = connect
	binary.BigEndian.PutUint32(req[12:16], txID)
	if _, err := conn.Write(req[:]); err != nil {
		return trackerDiag{URL: rawURL, OK: false, Error: err.Error()}
	}
	var resp [32]byte
	n, err := conn.Read(resp[:])
	if err != nil {
		return trackerDiag{URL: rawURL, OK: false, Error: err.Error()}
	}
	if n < 16 || binary.BigEndian.Uint32(resp[0:4]) != 0 || binary.BigEndian.Uint32(resp[4:8]) != txID {
		return trackerDiag{URL: rawURL, OK: false, Error: "unexpected BEP-15 connect response"}
	}
	return trackerDiag{
		URL:       rawURL,
		OK:        true,
		LatencyMs: time.Since(start).Milliseconds(),
	}
}

func probeLocalBTPort(port int) portDiag {
	out := portDiag{Port: port}
	var errs []string
	if ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port)); err == nil {
		out.TCP = true
		_ = ln.Close()
	} else {
		errs = append(errs, "tcp: "+err.Error())
	}
	if pc, err := net.ListenPacket("udp", fmt.Sprintf(":%d", port)); err == nil {
		out.UDP = true
		_ = pc.Close()
	} else {
		errs = append(errs, "udp: "+err.Error())
	}
	if len(errs) > 0 {
		out.Error = strings.Join(errs, "; ")
	}
	return out
}

func runDoctor(a *cli.ParsedArgs) (int, error) {
	relays := resolveRelays(a)
	trackers := resolveTrackers(cli.FlagAll(a, "tracker"), cli.HasFlag(a, "no-default-trackers"))
	btPort := 51413
	if p := cli.Flag(a, "bt-port"); p != "" {
		if v, err := strconv.Atoi(p); err == nil && v > 0 && v <= 65535 {
			btPort = v
		}
	}

	timeout := 5 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	relayResults := make([]relayDiag, len(relays))
	trackerResults := make([]trackerDiag, len(trackers))

	var wg sync.WaitGroup
	for i, r := range relays {
		wg.Add(1)
		go func(idx int, rURL string) {
			defer wg.Done()
			relayResults[idx] = probeRelayWS(ctx, rURL, timeout)
		}(i, r)
	}
	for i, tr := range trackers {
		wg.Add(1)
		go func(idx int, tURL string) {
			defer wg.Done()
			trackerResults[idx] = probeUDPTracker(tURL, timeout)
		}(i, tr)
	}
	wg.Wait()

	portCheck := probeLocalBTPort(btPort)
	proxies := proxyDiag{
		NostrProxy: strings.TrimSpace(os.Getenv("NF_NOSTR_PROXY")),
		AllProxy:   strings.TrimSpace(os.Getenv("ALL_PROXY")),
		HTTPProxy:  strings.TrimSpace(os.Getenv("HTTP_PROXY")),
		HTTPSProxy: strings.TrimSpace(os.Getenv("HTTPS_PROXY")),
		HFMirrors:  resolveHFMirrors(a),
	}

	relaysOK := 0
	for _, r := range relayResults {
		if r.OK {
			relaysOK++
		}
	}
	trackersOK := 0
	for _, t := range trackerResults {
		if t.OK {
			trackersOK++
		}
	}

	return 0, writeJSON(os.Stdout, struct {
		OK         bool          `json:"ok"`
		RelaysOK   int           `json:"relaysOk"`
		TrackersOK int           `json:"trackersOk"`
		Relays     []relayDiag   `json:"relays"`
		Trackers   []trackerDiag `json:"trackers"`
		LocalPort  portDiag      `json:"localPort"`
		Proxies    proxyDiag     `json:"proxies"`
	}{
		OK:         relaysOK > 0,
		RelaysOK:   relaysOK,
		TrackersOK: trackersOK,
		Relays:     relayResults,
		Trackers:   trackerResults,
		LocalPort:  portCheck,
		Proxies:    proxies,
	})
}
