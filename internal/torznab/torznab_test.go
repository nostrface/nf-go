package torznab

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sampleItems() []Item {
	return []Item{
		{
			Title:      "Llama-3-8B Instruct",
			ModelID:    "meta-llama/llama-3-8b",
			Magnet:     "magnet:?xt=urn:btih:abc123&dn=Llama-3-8B",
			InfoHash:   "abc123def456",
			Size:       16000000000,
			Pubdate:    FormatPubdate(1700000000),
			Categories: []string{"models"},
			License:    "llama3",
			Sha256:     "deadbeef",
		},
		{
			Title:      "Qwen2.5-7B",
			ModelID:    "qwen/qwen2.5-7b",
			Magnet:     "magnet:?xt=urn:btih:def789&dn=Qwen2.5-7B",
			InfoHash:   "def789",
			Size:       8000000000,
			Pubdate:    FormatPubdate(1700100000),
			Categories: []string{"models"},
		},
	}
}

func newTestServer(t *testing.T, search SearchFunc, jsonMode bool, ttl time.Duration) *httptest.Server {
	t.Helper()
	srv := NewServer(search, Options{JSON: jsonMode, CacheTTL: ttl})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	return ts
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	var buf strings.Builder
	if _, err := io.Copy(&buf, resp.Body); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func unmarshalNoHeader(data []byte, v any) error {
	dec := xml.NewDecoder(strings.NewReader(strings.TrimPrefix(string(data), xml.Header)))
	return dec.Decode(v)
}

func TestCapsXML(t *testing.T) {
	ts := newTestServer(t, func(ctx context.Context) ([]Item, error) { return sampleItems(), nil }, false, DefaultCacheTTL)

	resp, err := http.Get(ts.URL + "/api?t=caps")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/xml" {
		t.Fatalf("content-type = %q, want application/xml", ct)
	}
	body := readAll(t, resp)
	if !strings.Contains(body, `<category id="2000" name="AI Models"`) {
		t.Fatalf("caps body missing category 2000:\n%s", body)
	}
	if !strings.Contains(body, "AI model publications (NIP-35 kind 2003)") {
		t.Fatalf("caps body missing category content:\n%s", body)
	}
	if !strings.Contains(body, `<search available="yes"`) {
		t.Fatalf("caps body missing search entry:\n%s", body)
	}
	// XML must parse.
	var doc capsDoc
	if err := unmarshalNoHeader([]byte(body), &doc); err != nil {
		t.Fatalf("caps XML invalid: %v", err)
	}
}

func TestCapsJSON(t *testing.T) {
	ts := newTestServer(t, func(ctx context.Context) ([]Item, error) { return sampleItems(), nil }, true, DefaultCacheTTL)

	resp, err := http.Get(ts.URL + "/api?t=caps")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type = %q, want application/json", ct)
	}
	var out struct {
		OK   bool `json:"ok"`
		Caps struct {
			Category  int      `json:"category"`
			Search    []string `json:"search"`
			TVSearch  []string `json:"tvsearch"`
		} `json:"caps"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.Caps.Category != 2000 {
		t.Fatalf("caps json = %+v", out)
	}
	if len(out.Caps.Search) != 1 || out.Caps.Search[0] != "q" {
		t.Fatalf("caps search params = %v", out.Caps.Search)
	}
}

func TestSearchRSS(t *testing.T) {
	ts := newTestServer(t, func(ctx context.Context) ([]Item, error) { return sampleItems(), nil }, false, DefaultCacheTTL)

	resp, err := http.Get(ts.URL + "/api?t=search&q=llama")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/xml" {
		t.Fatalf("content-type = %q", ct)
	}
	body := readAll(t, resp)
	for _, want := range []string{
		"<rss version=\"2.0\"",
		"<title>Llama-3-8B Instruct</title>",
		"<guid isPermaLink=\"false\">magnet:?xt=urn:btih:abc123&amp;dn=Llama-3-8B</guid>",
		"<link>magnet:?xt=urn:btih:abc123&amp;dn=Llama-3-8B</link>",
		"<comments>magnet:?xt=urn:btih:abc123&amp;dn=Llama-3-8B</comments>",
		"<pubDate>Tue, 14 Nov 2023 22:13:20 UTC</pubDate>",
		"<size>16000000000</size>",
		"<enclosure url=\"magnet:?xt=urn:btih:abc123&amp;dn=Llama-3-8B\" length=\"16000000000\" type=\"application/x-bittorrent\"",
		"<attr name=\"infohash\">abc123def456</attr>",
		"<attr name=\"modelId\">meta-llama/llama-3-8b</attr>",
		"<attr name=\"license\">llama3</attr>",
		"<attr name=\"sha256\">deadbeef</attr>",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("search RSS missing %q:\n%s", want, body)
		}
	}
	// q=llama filters out Qwen2.5-7B.
	if strings.Contains(body, "Qwen") {
		t.Fatalf("search RSS should not contain filtered item:\n%s", body)
	}
}

func TestSearchJSON(t *testing.T) {
	ts := newTestServer(t, func(ctx context.Context) ([]Item, error) { return sampleItems(), nil }, true, DefaultCacheTTL)

	resp, err := http.Get(ts.URL + "/api?t=search&q=qwen")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var out struct {
		OK      bool   `json:"ok"`
		T       string `json:"t"`
		Q       string `json:"q"`
		Count   int    `json:"count"`
		Results []Item `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.T != "search" || out.Q != "qwen" || out.Count != 1 {
		t.Fatalf("search json = %+v", out)
	}
	if len(out.Results) != 1 || out.Results[0].Title != "Qwen2.5-7B" {
		t.Fatalf("search results = %+v", out.Results)
	}
	if out.Results[0].InfoHash != "def789" || out.Results[0].Size != 8000000000 {
		t.Fatalf("search result fields = %+v", out.Results[0])
	}
}

// TestSearchJSONPrettyPrinted pins torznab.ts:219 — the search/tvsearch
// JSON response is JSON.stringify(x, null, 2): 2-space indent, no trailing
// newline, and no HTML-character escaping (JS does not escape & < >).
func TestSearchJSONPrettyPrinted(t *testing.T) {
	ts := newTestServer(t, func(ctx context.Context) ([]Item, error) { return sampleItems(), nil }, true, DefaultCacheTTL)

	resp, err := http.Get(ts.URL + "/api?t=search&q=qwen")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if !strings.Contains(text, "\n  \"ok\": true") {
		t.Fatalf("search JSON must be pretty-printed with 2-space indent:\n%s", text)
	}
	if strings.HasSuffix(text, "\n") {
		t.Fatalf("pretty JSON must not carry a trailing newline (JSON.stringify adds none)")
	}
	if strings.Contains(text, `\u0026`) || strings.Contains(text, `\u003c`) || strings.Contains(text, `\u003e`) {
		t.Fatalf("magnet '&' must not be escaped like Go's HTML-escaping marshal does:\n%s", text)
	}
	if !strings.Contains(text, "magnet:?xt=urn:btih:def789&dn=Qwen2.5-7B") {
		t.Fatalf("raw magnet missing:\n%s", text)
	}
	// Key order matches the TS object literal { ok, t, q, count, results }.
	prev := -1
	for _, key := range []string{`"ok":`, `"t":`, `"q":`, `"count":`, `"results":`} {
		idx := strings.Index(text, key)
		if idx < 0 || idx <= prev {
			t.Fatalf("key %s out of order or missing (idx=%d):\n%s", key, idx, text)
		}
		prev = idx
	}
}

func TestTVSearchAlias(t *testing.T) {
	ts := newTestServer(t, func(ctx context.Context) ([]Item, error) { return sampleItems(), nil }, true, DefaultCacheTTL)

	resp, err := http.Get(ts.URL + "/api?t=tvsearch&q=")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		OK    bool  `json:"ok"`
		T     string `json:"t"`
		Count int   `json:"count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.T != "tvsearch" || out.Count != 2 {
		t.Fatalf("tvsearch json = %+v", out)
	}
}

func TestNotFound(t *testing.T) {
	ts := newTestServer(t, func(ctx context.Context) ([]Item, error) { return sampleItems(), nil }, true, DefaultCacheTTL)

	resp, err := http.Get(ts.URL + "/other")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type = %q", ct)
	}
	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.OK || out.Error != "not found; try /api?t=caps" {
		t.Fatalf("404 body = %+v", out)
	}
}

func TestUnknownT(t *testing.T) {
	ts := newTestServer(t, func(ctx context.Context) ([]Item, error) { return sampleItems(), nil }, true, DefaultCacheTTL)

	resp, err := http.Get(ts.URL + "/api?t=bogus")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.OK || !strings.Contains(out.Error, `unsupported t="bogus"`) {
		t.Fatalf("400 body = %+v", out)
	}
}

func TestRelayFailureJSON502(t *testing.T) {
	ts := newTestServer(t, func(ctx context.Context) ([]Item, error) {
		return nil, errors.New("relay timeout after 8000ms")
	}, true, DefaultCacheTTL)

	resp, err := http.Get(ts.URL + "/api?t=search&q=x")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 502 {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.OK || !strings.Contains(out.Error, "relay timeout") {
		t.Fatalf("502 body = %+v", out)
	}
}

func TestRelayFailureEmptyFeedXML(t *testing.T) {
	ts := newTestServer(t, func(ctx context.Context) ([]Item, error) {
		return nil, errors.New("dial tcp: connection refused")
	}, false, DefaultCacheTTL)

	resp, err := http.Get(ts.URL + "/api?t=search&q=x")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200 (empty feed)", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/xml" {
		t.Fatalf("content-type = %q", ct)
	}
	body := readAll(t, resp)
	if !strings.Contains(body, "<rss") || strings.Contains(body, "<item>") {
		t.Fatalf("expected empty feed, got:\n%s", body)
	}
}

func TestCacheReuse(t *testing.T) {
	calls := 0
	search := func(ctx context.Context) ([]Item, error) {
		calls++
		return sampleItems(), nil
	}
	ts := newTestServer(t, search, true, 100*time.Millisecond)

	for i := 0; i < 3; i++ {
		resp, err := http.Get(ts.URL + "/api?t=search&q=")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	if calls != 1 {
		t.Fatalf("search called %d times within TTL, want 1", calls)
	}

	time.Sleep(150 * time.Millisecond)
	resp, err := http.Get(ts.URL + "/api?t=search&q=")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if calls != 2 {
		t.Fatalf("search called %d times after TTL expiry, want 2", calls)
	}
}

func TestMaxResultsCap(t *testing.T) {
	many := make([]Item, 150)
	for i := range many {
		many[i] = Item{Title: "model", ModelID: "org/model", Magnet: "magnet:x", InfoHash: "h", Size: 1, Pubdate: FormatPubdate(1700000000)}
	}
	ts := newTestServer(t, func(ctx context.Context) ([]Item, error) { return many, nil }, true, DefaultCacheTTL)

	resp, err := http.Get(ts.URL + "/api?t=search&q=")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		Count int `json:"count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.Count != 100 {
		t.Fatalf("count = %d, want 100 (caps limit)", out.Count)
	}
}

func TestFilterItemsTokens(t *testing.T) {
	items := sampleItems()
	got := FilterItems(items, "META LLAMA")
	if len(got) != 1 || got[0].Title != "Llama-3-8B Instruct" {
		t.Fatalf("token filter = %+v", got)
	}
	got = FilterItems(items, "")
	if len(got) != 2 {
		t.Fatalf("empty query should return all, got %d", len(got))
	}
	got = FilterItems(items, "llama qwen")
	if len(got) != 0 {
		t.Fatalf("all-tokens-must-match filter = %+v", got)
	}
}

func TestFormatPubdate(t *testing.T) {
	got := FormatPubdate(1700000000)
	if got != "Tue, 14 Nov 2023 22:13:20 UTC" {
		t.Fatalf("FormatPubdate(1700000000) = %q", got)
	}
}