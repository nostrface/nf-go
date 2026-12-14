package catalog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// fetcher performs HTTP GETs with an injectable timeout and base URL.
// Tests use httptest servers and never the real internet.
type fetcher struct {
	client  *http.Client
	timeout time.Duration
}

func newFetcher(timeout time.Duration) *fetcher {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &fetcher{
		client:  &http.Client{Timeout: timeout},
		timeout: timeout,
	}
}

// get issues GET url; the caller must Close the returned body. Non-2xx
// responses become an error mirroring import.ts fetchTextWithTimeout
// ("HTTP <status> for <url>"); timeouts become "timeout after <ms>ms ...".
func (f *fetcher) get(url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/plain, */*")
	res, err := f.client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("timeout after %dms fetching %s", f.timeout.Milliseconds(), url)
		}
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		res.Body.Close()
		return nil, fmt.Errorf("HTTP %d for %s", res.StatusCode, url)
	}
	return res.Body, nil
}

func trimSlashes(s string) string { return strings.TrimRight(s, "/") }
