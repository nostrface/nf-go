package hf

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// IsRepoID reports whether s matches Hugging Face's `[org/]name` repository ID syntax.
func IsRepoID(s string) bool {
	return idRE.MatchString(strings.TrimSpace(s))
}

// SearchOptions controls SearchRepos.
type SearchOptions struct {
	Type       RepoType
	Limit      int
	TimeoutMS  int
	Token      string
	Endpoint   string
	HTTPClient *http.Client
}

// SearchRepos queries `GET /api/{models|datasets}?search=<query>&limit=<limit>&full=true`
// and parses each hit into an Import metadata summary.
func SearchRepos(query string, opts SearchOptions) ([]*Import, error) {
	q := strings.TrimSpace(query)
	if q == "" {
		return nil, nil
	}
	if opts.Type == "" {
		opts.Type = ModelRepo
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	endpoint := strings.TrimRight(opts.Endpoint, "/")
	if endpoint == "" {
		endpoint = Endpoint
	}
	timeout := opts.TimeoutMS
	if timeout <= 0 {
		timeout = TimeoutMs
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: time.Duration(timeout) * time.Millisecond}
	}
	if tok := Token(opts.Token); tok != "" {
		client = withBearer(client, tok, endpoint)
	}

	u := fmt.Sprintf(
		"%s/api/%ss?search=%s&limit=%s&full=true",
		endpoint,
		string(opts.Type),
		url.QueryEscape(q),
		strconv.Itoa(limit),
	)
	page, err := getJSON(client, u)
	if err != nil {
		return nil, err
	}
	arr, ok := page.body.([]any)
	if !ok {
		return nil, fmt.Errorf("hf-search: expected JSON array from %ss search API", opts.Type)
	}
	out := make([]*Import, 0, len(arr))
	for _, item := range arr {
		imp, perr := ParseRepoAPI(item, opts.Type, "", endpoint)
		if perr != nil || imp == nil || imp.ModelID == "" {
			continue
		}
		out = append(out, imp)
	}
	return out, nil
}

// CommitInfo summarizes one upstream Git commit from Hugging Face's commits API.
type CommitInfo struct {
	ID        string
	Title     string
	CreatedAt int64
}

// FetchCommits queries `GET /api/{models|datasets}/<id>/commits/<rev>` for
// upstream commit history when a repository has no NostrFace relay revisions yet.
func FetchCommits(id string, opts FetchOptions) ([]CommitInfo, error) {
	if opts.Type == "" {
		opts.Type = ModelRepo
	}
	if !idRE.MatchString(id) {
		return nil, fmt.Errorf("hf-commits: invalid %s id %q", opts.Type, id)
	}
	endpoint := strings.TrimRight(opts.Endpoint, "/")
	if endpoint == "" {
		endpoint = Endpoint
	}
	timeout := opts.TimeoutMS
	if timeout <= 0 {
		timeout = TimeoutMs
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: time.Duration(timeout) * time.Millisecond}
	}
	if tok := Token(opts.Token); tok != "" {
		client = withBearer(client, tok, endpoint)
	}
	rev := strings.TrimSpace(opts.Revision)
	if rev == "" {
		rev = "main"
	}
	u := fmt.Sprintf("%s/api/%ss/%s/commits/%s", endpoint, string(opts.Type), encodeID(id), url.PathEscape(rev))
	page, err := getJSON(client, u)
	if err != nil {
		return nil, err
	}
	arr, ok := page.body.([]any)
	if !ok {
		return nil, fmt.Errorf("hf-commits: expected JSON array")
	}
	out := make([]CommitInfo, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		cid, _ := m["id"].(string)
		if cid == "" {
			cid, _ = m["commit_id"].(string)
		}
		cid = strings.ToLower(strings.TrimSpace(cid))
		if cid == "" {
			continue
		}
		title, _ := m["title"].(string)
		var ts int64
		for _, k := range []string{"createdAt", "date", "created_at"} {
			if raw, ok := m[k].(string); ok && raw != "" {
				if parsed, terr := time.Parse(time.RFC3339, raw); terr == nil {
					ts = parsed.Unix()
					break
				}
				if parsed, terr := time.Parse(time.RFC3339Nano, raw); terr == nil {
					ts = parsed.Unix()
					break
				}
			}
		}
		out = append(out, CommitInfo{
			ID:        cid,
			Title:     title,
			CreatedAt: ts,
		})
	}
	return out, nil
}
