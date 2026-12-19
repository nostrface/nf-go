package netutil

import (
	"net/http"
	"net/url"
	"testing"
)

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"HTTP_PROXY", "http_proxy",
		"HTTPS_PROXY", "https_proxy",
		"ALL_PROXY", "all_proxy",
		"NO_PROXY", "no_proxy",
	} {
		t.Setenv(k, "")
	}
}

func TestProxyFromEnvironmentAllProxySocks5h(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("ALL_PROXY", "socks5h://127.0.0.1:1080")

	req, _ := http.NewRequest("GET", "https://huggingface.co/model.bin", nil)
	got, err := ProxyFromEnvironment(req)
	if err != nil {
		t.Fatalf("ProxyFromEnvironment error: %v", err)
	}
	if got == nil || got.String() != "socks5h://127.0.0.1:1080" {
		t.Fatalf("got proxy %v, want socks5h://127.0.0.1:1080", got)
	}

	// Loopback must bypass ALL_PROXY.
	localReq, _ := http.NewRequest("GET", "http://127.0.0.1:8080/file", nil)
	localProxy, err := ProxyFromEnvironment(localReq)
	if err != nil {
		t.Fatalf("local ProxyFromEnvironment error: %v", err)
	}
	if localProxy != nil {
		t.Fatalf("expected nil proxy for loopback, got %v", localProxy)
	}
}

func TestProxyHTTPSOverridesAllProxy(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("ALL_PROXY", "socks5h://127.0.0.1:1080")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:8888")

	req, _ := http.NewRequest("GET", "https://huggingface.co/model.bin", nil)
	got, err := ProxyFromEnvironment(req)
	if err != nil {
		t.Fatalf("ProxyFromEnvironment error: %v", err)
	}
	if got == nil || got.String() != "http://127.0.0.1:8888" {
		t.Fatalf("got proxy %v, want http://127.0.0.1:8888", got)
	}
}

func TestProxyURLForWebSocketAndNoProxy(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("ALL_PROXY", "socks5h://127.0.0.1:1080")
	t.Setenv("NO_PROXY", "relay2.nostrface.co")

	u1, _ := url.Parse("wss://relay.nostrface.co")
	got1, err := ProxyURLFor(u1)
	if err != nil || got1 == nil || got1.String() != "socks5h://127.0.0.1:1080" {
		t.Fatalf("wss relay proxy = (%v, %v), want socks5h://127.0.0.1:1080", got1, err)
	}

	u2, _ := url.Parse("wss://relay2.nostrface.co")
	got2, err := ProxyURLFor(u2)
	if err != nil || got2 != nil {
		t.Fatalf("NO_PROXY relay2 = (%v, %v), want (nil, nil)", got2, err)
	}
}

func TestSplitNostrProxyLeavesHTTPSDirect(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("NF_NOSTR_PROXY", "socks5h://127.0.0.1:9050")

	wsURL, _ := url.Parse("wss://relay.nostrface.co")
	gotWS, err := ProxyURLFor(wsURL)
	if err != nil || gotWS == nil || gotWS.String() != "socks5h://127.0.0.1:9050" {
		t.Fatalf("wss relay with NF_NOSTR_PROXY = (%v, %v), want socks5h://127.0.0.1:9050", gotWS, err)
	}

	httpReq, _ := http.NewRequest("GET", "https://huggingface.co/model.bin", nil)
	gotHTTP, err := ProxyFromEnvironment(httpReq)
	if err != nil || gotHTTP != nil {
		t.Fatalf("https with only NF_NOSTR_PROXY = (%v, %v), want (nil, nil)", gotHTTP, err)
	}
}
