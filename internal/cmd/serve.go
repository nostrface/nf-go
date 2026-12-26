package cmd

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"time"

	"github.com/nostrface/nf-go/internal/cli"
	"github.com/nostrface/nf-go/internal/hfproxy"
)

func init() {
	cli.Hooks["serve"] = runServe
	cli.Hooks["hf-proxy"] = runServe
	cli.Hooks["ui"] = runUI
}

func runUI(a *cli.ParsedArgs) (int, error) {
	return runServeWithMode(a, true, !cli.HasFlag(a, "no-open"))
}

// runServe implements `nf serve` / `nf hf-proxy`: local Hugging Face
// HF_ENDPOINT proxy backed by signed Nostr kind-2003 events, BitTorrent P2P,
// WebSeeds, and IPFS gateways (plus optional `--ui`).
func runServe(a *cli.ParsedArgs) (int, error) {
	return runServeWithMode(a, cli.HasFlag(a, "ui"), false)
}

func runServeWithMode(a *cli.ParsedArgs, uiEnabled, openBrowser bool) (int, error) {
	var relays []string
	if uiEnabled {
		relays = resolveUIRelays(a)
	} else {
		relays = resolveRelays(a)
		if len(relays) == 0 {
			return 0, errors.New("serve: --relay ws://a or --relays a,b is required")
		}
	}
	host := cli.Flag(a, "host")
	if host == "" {
		host = "127.0.0.1"
	}
	port := 8765
	if ps := cli.Flag(a, "port"); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p < 0 || p > 65535 {
			if uiEnabled {
				return 0, errors.New("ui: --port must be an integer 0-65535")
			}
			return 0, errors.New("serve: --port must be an integer 0-65535")
		}
		port = p
	}
	engOpts, err := engineOptionsFromArgs(a)
	if err != nil {
		return 0, err
	}
	var peerTimeout, stallTimeout time.Duration
	if v := cli.Flag(a, "peer-timeout"); v != "" {
		if ms, perr := cli.ParseDuration(v); perr == nil && ms > 0 {
			peerTimeout = time.Duration(ms) * time.Millisecond
		}
	}
	if v := cli.Flag(a, "stall-timeout"); v != "" {
		if ms, perr := cli.ParseDuration(v); perr == nil && ms > 0 {
			stallTimeout = time.Duration(ms) * time.Millisecond
		}
	}
	cacheDir := cli.Flag(a, "cache-dir")
	if cacheDir == "" {
		cacheDir = cli.Flag(a, "dir")
	}
	opts := hfproxy.Options{
		Host:             host,
		Port:             port,
		Relays:           relays,
		CacheDir:         cacheDir,
		Authors:          trustedAuthors(a),
		P2P:              !cli.HasFlag(a, "no-p2p"),
		PeerTimeout:      peerTimeout,
		StallTimeout:     stallTimeout,
		UpstreamFallback: !isUpstreamDisabled(a),
		UpstreamBase:     resolveUpstreamEndpoint(a),
		EngineOptions:    engOpts,
		Log:              os.Stderr,
	}
	return serveHFProxyWithUI(opts, uiEnabled, openBrowser, torznabSignals())
}

func serveHFProxy(opts hfproxy.Options, sig <-chan os.Signal) (int, error) {
	return serveHFProxyWithUI(opts, false, false, sig)
}

func hfEndpointUsage(endpoint, goos string) string {
	if goos == "windows" {
		return `$env:HF_ENDPOINT="` + endpoint + `"`
	}
	return "export HF_ENDPOINT=" + endpoint
}

func serveHFProxyWithUI(opts hfproxy.Options, uiEnabled, openBrowser bool, sig <-chan os.Signal) (int, error) {
	srv, err := hfproxy.NewServer(opts)
	if err != nil {
		return 0, err
	}
	defer srv.Close()

	ln, err := net.Listen("tcp", net.JoinHostPort(opts.Host, strconv.Itoa(opts.Port)))
	if err != nil {
		return 0, err
	}
	actualPort := opts.Port
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		actualPort = tcpAddr.Port
	}
	endpoint := "http://" + net.JoinHostPort(opts.Host, strconv.Itoa(actualPort))

	var ui *uiState
	if uiEnabled {
		ui, err = newUIState(endpoint, srv, "")
		if err != nil {
			_ = ln.Close()
			return 0, err
		}
		defer ui.Close()
		srv.SetUIHandler(ui)
		ui.resumePersistedServices()
	}

	serviceName := "hf-proxy"
	if uiEnabled {
		serviceName = "nf-ui"
	}
	banner := map[string]any{
		"ok":               true,
		"service":          serviceName,
		"endpoint":         endpoint,
		"cacheDir":         srv.CacheDir(),
		"p2p":              opts.P2P,
		"upstreamFallback": opts.UpstreamFallback,
		"relays":           srv.Relays(),
		"usage":            hfEndpointUsage(endpoint, runtime.GOOS),
	}
	if uiEnabled {
		banner["uiUrl"] = endpoint + "/ui"
	}
	if err := writeJSON(os.Stdout, banner); err != nil {
		_ = ln.Close()
		return 0, err
	}

	if uiEnabled && openBrowser {
		openBrowserURL(endpoint + "/ui")
	}

	httpSrv := &http.Server{Handler: srv}
	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.Serve(ln) }()

	select {
	case <-sig:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServerStop(httpSrv, ctx)
		return 0, nil
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return 0, err
		}
		return 0, nil
	}
}
