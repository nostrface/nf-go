package bt

import (
	"reflect"
	"strings"
	"testing"
)

const (
	h40 = "0123456789abcdef0123456789abcdef01234567"
	h64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func TestCreateMagnetBothTopics(t *testing.T) {
	uri, err := CreateMagnet(MagnetOptions{
		InfoHashV1: h40,
		InfoHashV2: h64,
		Name:       "my model v1.0",
		Trackers:   []string{"http://tracker.example/announce", "udp://x:1337"},
		WebSeeds:   []string{"https://cdn.example/files/"},
		Length:     12345,
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "magnet:?xt=urn:btih:" + h40 +
		"&xt=urn:btmh:1220" + h64 +
		"&dn=my%20model%20v1.0" +
		"&tr=http%3A%2F%2Ftracker.example%2Fannounce" +
		"&tr=udp%3A%2F%2Fx%3A1337" +
		"&ws=https%3A%2F%2Fcdn.example%2Ffiles%2F" +
		"&xl=12345"
	if uri != want {
		t.Errorf("got\n%s\nwant\n%s", uri, want)
	}
}

func TestCreateMagnetValidation(t *testing.T) {
	if _, err := CreateMagnet(MagnetOptions{}); err == nil {
		t.Error("no hash should fail")
	}
	if _, err := CreateMagnet(MagnetOptions{InfoHashV1: "xyz"}); err == nil {
		t.Error("bad v1 hash should fail")
	}
	if _, err := CreateMagnet(MagnetOptions{InfoHashV2: strings.Repeat("ab", 31)}); err == nil {
		t.Error("bad v2 hash should fail")
	}
	// uppercase input is lowercased
	uri, err := CreateMagnet(MagnetOptions{InfoHashV1: strings.ToUpper(h40)})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(uri, "xt=urn:btih:"+h40) {
		t.Errorf("uppercase not lowercased: %s", uri)
	}
}

func TestParseMagnetRoundTrip(t *testing.T) {
	uri, err := CreateMagnet(MagnetOptions{
		InfoHashV1: h40,
		InfoHashV2: h64,
		Name:       "model & weights",
		Trackers:   []string{"http://t/announce"},
		WebSeeds:   []string{"https://s.example/a/", "https://s.example/b/"},
		Length:     999,
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseMagnet(uri)
	if err != nil {
		t.Fatal(err)
	}
	if p.InfoHashV1 != h40 || p.InfoHashV2 != h64 {
		t.Errorf("hashes = %q / %q", p.InfoHashV1, p.InfoHashV2)
	}
	if p.Name != "model & weights" {
		t.Errorf("name = %q", p.Name)
	}
	if !reflect.DeepEqual(p.Trackers, []string{"http://t/announce"}) {
		t.Errorf("trackers = %v", p.Trackers)
	}
	if !reflect.DeepEqual(p.WebSeeds, []string{"https://s.example/a/", "https://s.example/b/"}) {
		t.Errorf("webSeeds = %v", p.WebSeeds)
	}
	if !p.HasLength || p.Length != 999 {
		t.Errorf("length = %d (has=%v)", p.Length, p.HasLength)
	}
}

func TestParseMagnetUppercaseAndErrors(t *testing.T) {
	// uppercase v1 hex is accepted and lowercased
	uri := "magnet:?xt=urn:btih:" + strings.ToUpper(h40)
	p, err := ParseMagnet(uri)
	if err != nil {
		t.Fatal(err)
	}
	if p.InfoHashV1 != h40 {
		t.Errorf("InfoHashV1 = %q", p.InfoHashV1)
	}
	for _, bad := range []string{
		"http://example.com",             // not a magnet
		"magnet:?dn=name",                // missing xt
		"magnet:?xt=urn:btih:short",      // bad v1
		"magnet:?xt=urn:btmh:1210" + h64, // wrong multihash code
		"magnet:?xt=urn:btmh:1220" + h40, // too-short v2
		"magnet:?xt=urn:sha1:" + h40,     // unsupported xt
	} {
		if _, err := ParseMagnet(bad); err == nil {
			t.Errorf("ParseMagnet(%q) = nil error, want error", bad)
		}
	}
}

func TestParseMagnetLegacyJoinedWebSeeds(t *testing.T) {
	uri := "magnet:?xt=urn:btih:" + h40 + "&ws=https%3A%2F%2Fa.example%2F,https%3A%2F%2Fb.example%2F"
	p, err := ParseMagnet(uri)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.WebSeeds, []string{"https://a.example/", "https://b.example/"}) {
		t.Errorf("legacy joined ws = %v", p.WebSeeds)
	}
	// non-scheme pieces are kept as one seed
	uri2 := "magnet:?xt=urn:btih:" + h40 + "&ws=a,b"
	p2, err := ParseMagnet(uri2)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p2.WebSeeds, []string{"a,b"}) {
		t.Errorf("non-scheme ws = %v", p2.WebSeeds)
	}
}
