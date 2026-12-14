package scrape

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseDuration(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"90s", 90_000},
		{"15m", 900_000},
		{"1h30m", 5_400_000},
		{"2d", 172_800_000},
		{"5000ms", 5_000},
		{"30", 30_000},
		{"1.5s", 1_500},
		{" 45s ", 45_000},
		{"1h2m3s", 3_723_000},
	}
	for _, c := range cases {
		got, err := ParseDuration(c.in)
		if err != nil {
			t.Errorf("ParseDuration(%q) error: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("ParseDuration(%q) = %d, want %d", c.in, got, c.want)
		}
	}
	for _, bad := range []string{"", "abc", "90x", "1h30", "s", "1h30m5x"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("ParseDuration(%q) expected error", bad)
		}
	}
}

func TestHTTPScrapeURL(t *testing.T) {
	cases := []struct{ in, want string }{
		{"http://tracker.example/announce", "http://tracker.example/scrape"},
		{"http://tracker.example:2710/announce", "http://tracker.example:2710/scrape"},
		{"http://tracker.example/announce.php", "http://tracker.example/scrape.php"},
		{"https://tracker.example/a/b/announce", "https://tracker.example/a/b/scrape"},
		{"http://tracker.example/announce?key=1", "http://tracker.example/scrape?key=1"},
		{"http://tracker.example/tracker", ""},
		{"not a url", ""},
	}
	for _, c := range cases {
		if got := HTTPScrapeURL(c.in); got != c.want {
			t.Errorf("HTTPScrapeURL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestScrapeHTTP(t *testing.T) {
	h1 := strings.Repeat("ab", 20)
	h2 := strings.Repeat("cd", 20)

	// files dict: d<key> d7:complete i200e 7:incomplete i50e 9:downloaded i1200e e ...
	files := []byte{}
	files = append(files, 'd')
	for _, h := range []string{h1, h2} {
		key, _ := hex.DecodeString(h)
		files = append(files, fmt.Sprintf("%d:", len(key))...)
		files = append(files, key...)
		files = append(files, []byte("d8:completei200e10:incompletei50e10:downloadedi1200ee")...)
	}
	files = append(files, 'e')
	body := append([]byte("d5:files"), files...)
	body = append(body, 'e')

	var lastQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastQuery = r.URL.RawQuery
		if !strings.HasPrefix(r.URL.Path, "/scrape") {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Write(body)
	}))
	defer srv.Close()

	res := ScrapeTracker(srv.URL+"/announce", []string{h1, h2}, Options{TimeoutMS: 2000})
	if !res.OK {
		t.Fatalf("scrape not ok: %s", res.Error)
	}
	if c := res.Counts[h1]; c.Seeders != 200 || c.Leechers != 50 || c.Completed != 1200 {
		t.Errorf("counts h1 = %+v", c)
	}
	if !strings.Contains(lastQuery, "info_hash=") {
		t.Errorf("query missing info_hash: %q", lastQuery)
	}
}

func TestScrapeHTTPFailureReason(t *testing.T) {
	body := []byte("d14:failure reason23:tracker is down at presente")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	}))
	defer srv.Close()
	res := ScrapeTracker(srv.URL+"/announce", []string{strings.Repeat("ef", 20)}, Options{})
	if res.OK || !strings.Contains(res.Error, "tracker is down") {
		t.Errorf("res = %+v", res)
	}
}

func TestScrapeHTTPBatching(t *testing.T) {
	// 60 hashes -> 2 requests of 50 + 10.
	hashes := make([]string, 60)
	for i := range hashes {
		hashes[i] = fmt.Sprintf("%040x", i)
	}
	var reqCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount++
		body := []byte("d5:filesdee")
		w.Write(body)
	}))
	defer srv.Close()
	res := ScrapeTracker(srv.URL+"/announce", hashes, Options{})
	if !res.OK {
		t.Fatalf("scrape not ok: %s", res.Error)
	}
	if reqCount != 2 {
		t.Errorf("requests = %d, want 2 (batches of 50)", reqCount)
	}
}

func TestUDPCodec(t *testing.T) {
	tid := uint32(0xdeadbeef)
	pkt := buildConnectPacket(tid)
	if len(pkt) != 16 {
		t.Fatalf("connect packet len = %d", len(pkt))
	}
	if binary.BigEndian.Uint64(pkt[0:8]) != udpProtocolID {
		t.Error("protocol id mismatch")
	}
	if binary.BigEndian.Uint32(pkt[12:16]) != tid {
		t.Error("tid mismatch")
	}

	// connect response
	resp := make([]byte, 16)
	binary.BigEndian.PutUint32(resp[0:4], actionConnect)
	copy(resp[4:8], pkt[12:16])
	binary.BigEndian.PutUint64(resp[8:16], 0x1122334455667788)
	id, err := parseConnectResponse(resp)
	if err != nil || id != 0x1122334455667788 {
		t.Errorf("parseConnectResponse = %d, %v", id, err)
	}
	if _, err := parseConnectResponse(make([]byte, 8)); err == nil {
		t.Error("expected short response error")
	}

	// scrape packet + response
	h := strings.Repeat("aa", 20)
	spkt, err := buildScrapePacket(0x1122334455667788, tid, []string{h})
	if err != nil || len(spkt) != 36 {
		t.Fatalf("scrape packet = %d, %v", len(spkt), err)
	}
	sresp := make([]byte, 8+12)
	binary.BigEndian.PutUint32(sresp[0:4], actionScrape)
	copy(sresp[4:8], spkt[12:16])
	binary.BigEndian.PutUint32(sresp[8:12], 42) // seeders
	binary.BigEndian.PutUint32(sresp[12:16], 0) // completed (beyond len → skipped)
	counts, err := parseScrapeResponse(sresp, []string{h})
	if err != nil {
		t.Fatalf("parseScrapeResponse: %v", err)
	}
	if c := counts[h]; c.Seeders != 42 {
		t.Errorf("counts = %+v", c)
	}

	// error response: [action][tid][message]
	eresp := []byte{0, 0, 0, actionError, 0, 0, 0, 0}
	eresp = append(eresp, []byte("nope")...)
	if _, err := parseScrapeResponse(eresp, []string{h}); err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("error response err = %v", err)
	}
}

func TestScrapeUDPRealServer(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no udp: %v", err)
	}
	defer pc.Close()
	connID := uint64(0x1122334455667788)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 16 {
				continue
			}
			action := binary.BigEndian.Uint32(buf[8:12])
			switch action {
			case actionConnect:
				resp := make([]byte, 16)
				// [action=0][tid][connectionID]
				copy(resp[4:8], buf[12:16]) // echo transaction id
				binary.BigEndian.PutUint64(resp[8:16], connID)
				pc.WriteTo(resp, addr)
			case actionScrape:
				nhash := (n - 16) / 20
				resp := make([]byte, 8+12*nhash)
				binary.BigEndian.PutUint32(resp[0:4], actionScrape)
				copy(resp[4:8], buf[12:16])
				for j := 0; j < nhash; j++ {
					o := 8 + 12*j
					binary.BigEndian.PutUint32(resp[o:o+4], uint32(5+j))  // seeders
					binary.BigEndian.PutUint32(resp[o+4:o+8], uint32(7))  // completed
					binary.BigEndian.PutUint32(resp[o+8:o+12], uint32(2)) // leechers
				}
				pc.WriteTo(resp, addr)
			}
		}
	}()

	h1 := strings.Repeat("ab", 20)
	h2 := strings.Repeat("cd", 20)
	url := fmt.Sprintf("udp://127.0.0.1:%d", pc.LocalAddr().(*net.UDPAddr).Port)
	res := ScrapeTracker(url, []string{h1, h2}, Options{TimeoutMS: 3000})
	if !res.OK {
		t.Fatalf("scrape not ok: %s", res.Error)
	}
	if c := res.Counts[h1]; c.Seeders != 5 || c.Leechers != 2 || c.Completed != 7 {
		t.Errorf("counts h1 = %+v, want seeders 5 leechers 2 completed 7", c)
	}
	if c := res.Counts[h2]; c.Seeders != 6 {
		t.Errorf("counts h2 = %+v, want seeders 6", c)
	}
}

func TestScrapeSwarmsMaxAggregation(t *testing.T) {
	h1 := strings.Repeat("ab", 20)
	h2 := strings.Repeat("cd", 20)
	fake := func(tracker string, hashes []string) (*TrackerScrape, error) {
		counts := map[string]Counts{}
		switch tracker {
		case "udp://a":
			counts[h1] = Counts{Seeders: 10, Leechers: 1, Completed: 100}
			// h2 not reported
		case "http://b/announce":
			counts[h1] = Counts{Seeders: 4, Leechers: 2, Completed: 200}
			counts[h2] = Counts{Seeders: 0, Leechers: 0, Completed: 0}
		case "udp://c":
			return nil, fmt.Errorf("boom")
		}
		return &TrackerScrape{Tracker: tracker, OK: true, Counts: counts}, nil
	}
	targets := []SwarmTarget{
		{InfoHash: strings.ToUpper(h1), Trackers: []string{"udp://a", "http://b/announce", "udp://c"}},
		{InfoHash: h2, Trackers: []string{"http://b/announce"}},
	}
	results := ScrapeSwarms(targets, Options{ScrapeFn: fake})
	if len(results) != 2 {
		t.Fatalf("results = %d", len(results))
	}
	r := results[0]
	if r.InfoHash != h1 {
		t.Errorf("infohash = %q, want %q", r.InfoHash, h1)
	}
	// max across trackers: seeders max(10,4)=10, leechers max(1,2)=2, completed max(100,200)=200
	if r.Seeders != 10 || r.Leechers != 2 || r.Completed != 200 {
		t.Errorf("aggregated = %+v, want {10 2 200}", r.Counts)
	}
	if r.Health != HealthImmortal {
		t.Errorf("health = %q, want immortal", r.Health)
	}
	if len(r.RespondedTrackers) != 2 {
		t.Errorf("responded = %v", r.RespondedTrackers)
	}
	// failing tracker recorded as error, not reported as missing
	var sawError, sawMissing bool
	for _, p := range r.PerTracker {
		if p.Tracker == "udp://c" && p.Error == "boom" {
			sawError = true
		}
	}
	if !sawError {
		t.Errorf("perTracker missing error for udp://c: %+v", r.PerTracker)
	}
	r2 := results[1]
	if r2.Seeders != 0 || r2.Health != HealthEndangered {
		t.Errorf("r2 = %+v", r2)
	}
	_ = sawMissing
}

func TestScrapeTrackerValidation(t *testing.T) {
	// invalid hash
	res := ScrapeTracker("udp://x:1/announce", []string{"zz"}, Options{})
	if res.OK || !strings.Contains(res.Error, "invalid v1 infohash") {
		t.Errorf("res = %+v", res)
	}
	// empty hashes → ok, no counts
	res = ScrapeTracker("udp://x:1/announce", nil, Options{})
	if !res.OK || len(res.Counts) != 0 {
		t.Errorf("empty res = %+v", res)
	}
	// unsupported protocol
	res = ScrapeTracker("ftp://x/announce", []string{hex.EncodeToString(make([]byte, 20))}, Options{})
	if res.OK || !strings.Contains(res.Error, "unsupported tracker protocol") {
		t.Errorf("res = %+v", res)
	}
	// udp without port
	res = ScrapeTracker("udp://x/announce", []string{strings.Repeat("ab", 20)}, Options{})
	if res.OK || !strings.Contains(res.Error, "no port") {
		t.Errorf("res = %+v", res)
	}
}

func TestClassifyHealth(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, HealthEndangered}, {2, HealthEndangered},
		{3, HealthVulnerable}, {9, HealthVulnerable},
		{10, HealthImmortal}, {500, HealthImmortal},
	}
	for _, c := range cases {
		if got := ClassifyHealth(c.in); got != c.want {
			t.Errorf("ClassifyHealth(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}
