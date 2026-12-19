// Package netutil provides environment-aware HTTP and WebSocket proxy helpers
// supporting HTTP_PROXY, HTTPS_PROXY, NO_PROXY, and ALL_PROXY (including
// socks5:// and socks5h://).
package netutil

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/net/http/httpproxy"
	"golang.org/x/net/proxy"
)

func init() {
	if tr, ok := http.DefaultTransport.(*http.Transport); ok {
		tr.Proxy = ProxyFromEnvironment
	}
}

func getenvAny(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// ProxyURLFor resolves the proxy URL for target using NF_NOSTR_PROXY (for
// ws/wss Nostr relay connections only, enabling split-proxy routing while
// keeping HTTPS WebSeeds direct), HTTP_PROXY, HTTPS_PROXY, NO_PROXY, and
// ALL_PROXY / all_proxy. Loopback hosts and NO_PROXY matches return (nil, nil).
func ProxyURLFor(target *url.URL) (*url.URL, error) {
	if target == nil {
		return nil, nil
	}
	// Map ws/wss onto http/https so httpproxy.Config applies the expected rules.
	lookup := *target
	origScheme := strings.ToLower(lookup.Scheme)
	isWS := origScheme == "ws" || origScheme == "wss"
	switch origScheme {
	case "ws":
		lookup.Scheme = "http"
	case "wss":
		lookup.Scheme = "https"
	}

	noProxy := getenvAny("NO_PROXY", "no_proxy")
	if isWS {
		if nostrProxy := getenvAny("NF_NOSTR_PROXY", "nf_nostr_proxy"); nostrProxy != "" {
			cfg := &httpproxy.Config{
				HTTPProxy:  nostrProxy,
				HTTPSProxy: nostrProxy,
				NoProxy:    noProxy,
				CGI:        os.Getenv("REQUEST_METHOD") != "",
			}
			return cfg.ProxyFunc()(&lookup)
		}
	}

	httpProxy := getenvAny("HTTP_PROXY", "http_proxy")
	httpsProxy := getenvAny("HTTPS_PROXY", "https_proxy")
	allProxy := getenvAny("ALL_PROXY", "all_proxy")

	if httpProxy == "" {
		httpProxy = allProxy
	}
	if httpsProxy == "" {
		httpsProxy = allProxy
	}
	if httpProxy == "" && httpsProxy == "" {
		return nil, nil
	}

	cfg := &httpproxy.Config{
		HTTPProxy:  httpProxy,
		HTTPSProxy: httpsProxy,
		NoProxy:    noProxy,
		CGI:        os.Getenv("REQUEST_METHOD") != "",
	}
	return cfg.ProxyFunc()(&lookup)
}

// ProxyFromEnvironment is a drop-in replacement for http.ProxyFromEnvironment
// that also honors ALL_PROXY / all_proxy (including socks5:// and socks5h://).
func ProxyFromEnvironment(req *http.Request) (*url.URL, error) {
	if req == nil || req.URL == nil {
		return nil, nil
	}
	return ProxyURLFor(req.URL)
}

// NewWebSocketDialer returns a gorilla/websocket Dialer configured with
// timeout and proxy support for HTTP_PROXY, HTTPS_PROXY, and ALL_PROXY
// (including socks5:// and socks5h://).
func NewWebSocketDialer(targetURL string, timeout time.Duration) *websocket.Dialer {
	baseDialer := &net.Dialer{Timeout: timeout}
	d := &websocket.Dialer{
		HandshakeTimeout: timeout,
		NetDialContext:   baseDialer.DialContext,
	}

	u, err := url.Parse(targetURL)
	if err != nil {
		return d
	}
	proxyURL, err := ProxyURLFor(u)
	if err != nil || proxyURL == nil {
		return d
	}

	scheme := strings.ToLower(proxyURL.Scheme)
	if scheme == "socks5" || scheme == "socks5h" {
		// golang.org/x/net/proxy.FromURL registers "socks5" (which always sends
		// hostnames to the SOCKS5 server, matching socks5h remote-DNS semantics).
		norm := *proxyURL
		norm.Scheme = "socks5"
		if socksDialer, serr := proxy.FromURL(&norm, baseDialer); serr == nil {
			if ctxDialer, ok := socksDialer.(proxy.ContextDialer); ok {
				d.NetDialContext = ctxDialer.DialContext
			} else {
				d.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return socksDialer.Dial(network, addr)
				}
			}
			return d
		}
	}

	// HTTP / HTTPS proxy: let gorilla/websocket perform HTTP CONNECT.
	d.Proxy = func(_ *http.Request) (*url.URL, error) {
		return proxyURL, nil
	}
	return d
}
