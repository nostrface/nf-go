// Package torznab implements the Torznab/Prowlarr-compatible HTTP endpoint
// (spec §4.7, apps/cli/src/torznab.ts). A single path /api serves:
//
//	GET /api?t=caps             capability XML (or JSON when JSON mode is on)
//	GET /api?t=search&q=<text>   RSS 2.0 feed of kind-2003 model events
//	GET /api?t=tvsearch&q=<t>   same feed (Sonarr-style alias)
//
// kind-2003 events map to torznab items: title, guid/link/comments=magnet,
// size=sum of file sizes, pubDate=created_at (RFC1123 UTC), category 2000
// (Newznab taxonomy), and attrs for infohash / modelId / license / sha256.
// In JSON mode the server returns machine-readable JSON instead of XML.
//
// The package deliberately does not import internal/nostr: it declares a
// local SearchFunc interface and Item struct so it compiles and tests
// independently; wiring to the real relay pool happens later.
package torznab

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// TorznabCategory is the Newznab category 2000 = models/AI mapping.
const TorznabCategory = 2000

// DefaultCacheTTL is the default in-process cache TTL for relay queries.
const DefaultCacheTTL = 3 * time.Second

// maxResults is the maximum number of items served per response (caps limits max=100).
const maxResults = 100

// Item is the neutral representation of a kind-2003 model event mapped to a
// torznab item. Pubdate is an RFC1123 UTC string (use FormatPubdate).
type Item struct {
	Title      string   `json:"title"`
	ModelID    string   `json:"modelId"`
	Magnet     string   `json:"magnet"`
	InfoHash   string   `json:"infoHash"`
	Size       int64    `json:"size"`
	Pubdate    string   `json:"pubdate"`
	Categories []string `json:"categories"`
	License    string   `json:"license,omitempty"`
	Sha256     string   `json:"sha256,omitempty"`
}

// SearchFunc returns the current set of items (e.g. a live relay query).
// The server wraps it with a TTL cache.
type SearchFunc func(ctx context.Context) ([]Item, error)

// FormatPubdate formats a unix timestamp as an RFC1123 UTC string,
// suitable for RSS pubDate.
func FormatPubdate(unix int64) string {
	return time.Unix(unix, 0).UTC().Format(time.RFC1123)
}

// Options configures the server.
type Options struct {
	// JSON serves JSON instead of XML (agent mode).
	JSON bool
	// CacheTTL is the cache TTL for item queries; default 3s.
	CacheTTL time.Duration
}

// Server is an http.Handler implementing the torznab endpoint.
type Server struct {
	search SearchFunc
	json   bool
	ttl    time.Duration

	mu    sync.Mutex
	cache *cacheEntry
}

type cacheEntry struct {
	at    time.Time
	items []Item
}

// NewServer creates a torznab server backed by search.
func NewServer(search SearchFunc, opts Options) *Server {
	if opts.CacheTTL <= 0 {
		opts.CacheTTL = DefaultCacheTTL
	}
	return &Server{search: search, json: opts.JSON, ttl: opts.CacheTTL}
}

func (s *Server) getItems(ctx context.Context) ([]Item, error) {
	s.mu.Lock()
	if s.cache != nil && time.Since(s.cache.at) < s.ttl {
		items := s.cache.items
		s.mu.Unlock()
		return items, nil
	}
	s.mu.Unlock()

	items, err := s.search(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.cache = &cacheEntry{at: time.Now(), items: items}
	s.mu.Unlock()
	return items, nil
}

// ServeHTTP implements the /api and /api/torznab endpoints.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api" && r.URL.Path != "/api/torznab" {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"ok":    false,
			"error": "not found; try /api?t=caps",
		})
		return
	}
	t := r.URL.Query().Get("t")
	q := r.URL.Query().Get("q")

	switch t {
	case "caps":
		if s.json {
			writeJSON(w, http.StatusOK, map[string]any{
				"ok": true,
				"caps": map[string]any{
					"category":  TorznabCategory,
					"search":   []string{"q"},
					"tvsearch": []string{"q"},
				},
			})
		} else {
			writeXML(w, http.StatusOK, BuildCapsXML())
		}
	case "search", "tvsearch":
		items, err := s.getItems(r.Context())
		if err != nil {
			if s.json {
				writeJSON(w, http.StatusBadGateway, map[string]any{
					"ok":    false,
					"error": err.Error(),
				})
			} else {
				// Without --json: an empty feed rather than an error.
				writeXML(w, http.StatusOK, BuildSearchXML(nil))
			}
			return
		}
		items = FilterItems(items, q)
		if len(items) > maxResults {
			items = items[:maxResults]
		}
		if s.json {
			// torznab.ts:219 — JSON.stringify({ ok, t, q, count, results }, null, 2)
			writePrettyJSON(w, http.StatusOK, searchJSON{
				OK:      true,
				T:       t,
				Q:       q,
				Count:   len(items),
				Results: items,
			})
		} else {
			writeXML(w, http.StatusOK, BuildSearchXML(items))
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"ok":    false,
			"error": fmt.Sprintf("unsupported t=%q (use caps|search|tvsearch)", t),
		})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(body)
}

// searchJSON mirrors the TS object literal `{ ok, t, q, count, results }`
// so the pretty output keeps the same key order.
type searchJSON struct {
	OK      bool   `json:"ok"`
	T       string `json:"t"`
	Q       string `json:"q"`
	Count   int    `json:"count"`
	Results []Item `json:"results"`
}

// writePrettyJSON emits JSON.stringify(v, null, 2)-equivalent output:
// 2-space indent, no HTML escaping (JS does not escape <, > or &), no
// trailing newline.
func writePrettyJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	body := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(body)
}

func writeXML(w http.ResponseWriter, status int, doc string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	w.Write([]byte(doc))
}

// ---- XML documents -------------------------------------------------------

// BuildCapsXML renders the capability document (Newznab category 2000).
func BuildCapsXML() string {
	cats := capsDoc{
		XMLName: xml.Name{Local: "caps"},
		Server: capsServer{
			Title:       "NostrFace",
			Version:     "0.2",
			URL:         "/",
			EncodeWidth: 100,
		},
		Limits: capsLimits{Max: 100},
		Searching: capsSearching{
			Search:      capsSearchEntry{Available: "yes", SupportedParams: "q"},
			TVSearch:    capsSearchEntry{Available: "yes", SupportedParams: "q"},
			MovieSearch: capsSearchEntry{Available: "no", SupportedParams: ""},
			AudioSearch:  capsSearchEntry{Available: "no", SupportedParams: ""},
		},
		Categories: capsCategories{
			Categories: []capsCategory{{
				ID:      TorznabCategory,
				Name:    "AI Models",
				Content: "AI model publications (NIP-35 kind 2003)",
			}},
		},
	}
	return marshalXML(cats)
}

type capsDoc struct {
	XMLName    xml.Name       `xml:"caps"`
	Server     capsServer     `xml:"server"`
	Limits     capsLimits     `xml:"limits"`
	Searching  capsSearching  `xml:"searching"`
	Categories capsCategories `xml:"categories"`
}

type capsServer struct {
	Title       string `xml:"title,attr"`
	Version     string `xml:"version,attr"`
	URL         string `xml:"url,attr"`
	EncodeWidth int    `xml:"encodewidth,attr"`
}

type capsLimits struct {
	Max int `xml:"max,attr"`
}

type capsSearching struct {
	Search      capsSearchEntry `xml:"search"`
	TVSearch    capsSearchEntry `xml:"tv-search"`
	MovieSearch capsSearchEntry `xml:"movie-search"`
	AudioSearch capsSearchEntry `xml:"audio-search"`
}

type capsSearchEntry struct {
	Available       string `xml:"available,attr"`
	SupportedParams string `xml:"supportedParams,attr"`
}

type capsCategories struct {
	Categories []capsCategory `xml:"category"`
}

type capsCategory struct {
	ID      int    `xml:"id,attr"`
	Name    string `xml:"name,attr"`
	Content string `xml:",chardata"`
}

// BuildSearchXML renders an RSS 2.0 feed for the given items.
func BuildSearchXML(items []Item) string {
	feed := rssFeed{
		XMLName:   xml.Name{Local: "rss"},
		Version:   "2.0",
		TorznabNS: "http://torznab.com/schemas/2015/feed",
		AttrNS:    "http://www.newznab.com/DTD/2010/feeds/attributes/",
		Channel:   rssChannel{Title: "NostrFace", Description: "Nostr-native open-weight model index (NIP-35 kind 2003)"},
	}
	for _, it := range items {
		item := rssItem{
			Title:    it.Title,
			GUID:     rssGUID{Value: it.Magnet, PermaLink: "false"},
			Link:     it.Magnet,
			Comments: it.Magnet,
			PubDate:  it.Pubdate,
			Size:     it.Size,
			Enclosure: rssEnclosure{
				URL:    it.Magnet,
				Length: it.Size,
				Type:   "application/x-bittorrent",
			},
			Category: rssCategory{XBTID: TorznabCategory, Name: "AI Models"},
		}
		addAttr := func(k, v string) {
			item.TorznabAttrs = append(item.TorznabAttrs, rssTorznabAttr{Name: k, Value: v})
			item.Attrs = append(item.Attrs, rssAttr{Name: k, Value: v})
		}
		addAttr("infohash", it.InfoHash)
		addAttr("modelId", it.ModelID)
		if it.License != "" {
			addAttr("license", it.License)
		}
		if it.Sha256 != "" {
			addAttr("sha256", it.Sha256)
		}
		feed.Channel.Items = append(feed.Channel.Items, item)
	}
	return marshalXML(feed)
}

type rssFeed struct {
	XMLName   xml.Name   `xml:"rss"`
	Version   string     `xml:"version,attr"`
	TorznabNS string     `xml:"xmlns:torznab,attr"`
	AttrNS    string     `xml:"xmlns:attr,attr"`
	Channel   rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title       string    `xml:"title"`
	Description string    `xml:"description"`
	Items       []rssItem `xml:"item"`
}

type rssItem struct {
	Title        string           `xml:"title"`
	GUID         rssGUID          `xml:"guid"`
	Link         string           `xml:"link"`
	Comments     string           `xml:"comments"`
	PubDate      string           `xml:"pubDate"`
	Size         int64            `xml:"size"`
	Enclosure    rssEnclosure     `xml:"enclosure"`
	Category     rssCategory      `xml:"category"`
	TorznabAttrs []rssTorznabAttr `xml:"torznab:attr"`
	Attrs        []rssAttr        `xml:"attr"`
}

type rssTorznabAttr struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type rssGUID struct {
	Value     string `xml:",chardata"`
	PermaLink string `xml:"isPermaLink,attr"`
}

type rssEnclosure struct {
	URL    string `xml:"url,attr"`
	Length int64  `xml:"length,attr"`
	Type   string `xml:"type,attr"`
}

type rssCategory struct {
	XBTID int    `xml:"xbtid,attr"`
	Name  string `xml:"name,attr"`
}

type rssAttr struct {
	Name  string `xml:"name,attr"`
	Value string `xml:",chardata"`
}

func marshalXML(v any) string {
	body, err := xml.Marshal(v)
	if err != nil {
		// Unreachable for the fixed structs above; fail loudly rather than serve garbage.
		panic(fmt.Sprintf("torznab: xml marshal: %v", err))
	}
	return xml.Header + string(body) + "\n"
}

// ---- filtering ------------------------------------------------------------

// FilterItems filters items by case-insensitive whitespace-token match on
// title/modelId. An empty query returns all items.
func FilterItems(items []Item, query string) []Item {
	tokens := strings.Fields(strings.ToLower(query))
	if len(tokens) == 0 {
		return items
	}
	out := make([]Item, 0, len(items))
	for _, it := range items {
		hay := strings.ToLower(it.Title + " " + it.ModelID)
		match := true
		for _, tok := range tokens {
			if !strings.Contains(hay, tok) {
				match = false
				break
			}
		}
		if match {
			out = append(out, it)
		}
	}
	return out
}