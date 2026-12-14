package cli

import (
	"reflect"
	"testing"
)

func TestParseArgsFlagValueAndEquals(t *testing.T) {
	a := ParseArgs([]string{"--id", "org/name", "--type=model", "--dir"})
	if got := Flag(a, "id"); got != "org/name" {
		t.Fatalf("id = %q, want org/name", got)
	}
	if got := Flag(a, "type"); got != "model" {
		t.Fatalf("type = %q, want model", got)
	}
	// value-less flag followed by end-of-args -> "true"
	if got := Flag(a, "dir"); got != "true" {
		t.Fatalf("dir = %q, want true", got)
	}
}

func TestParseArgsValueLookaheadStopsAtDoubleDash(t *testing.T) {
	a := ParseArgs([]string{"--runtime", "--chat"})
	// next token starts with "--" -> boolean "true"
	if got := Flag(a, "runtime"); got != "true" {
		t.Fatalf("runtime = %q, want true", got)
	}
}

func TestParseArgsRepeatable(t *testing.T) {
	a := ParseArgs([]string{"--relay", "ws://a", "--relays", "ws://b,ws://c", "--tracker", "udp://t"})
	if got := FlagAll(a, "relay"); !reflect.DeepEqual(got, []string{"ws://a"}) {
		t.Fatalf("relay = %v", got)
	}
	if got := FlagAll(a, "relays"); !reflect.DeepEqual(got, []string{"ws://b,ws://c"}) {
		t.Fatalf("relays = %v", got)
	}
	if got := RelayList(a); !reflect.DeepEqual(got, []string{"ws://a", "ws://b", "ws://c"}) {
		t.Fatalf("relayList = %v", got)
	}
}

func TestParseArgsPositional(t *testing.T) {
	a := ParseArgs([]string{"org/name", "--dir", "./models", "extra-pos"})
	if got := a.Positional; !reflect.DeepEqual(got, []string{"org/name", "extra-pos"}) {
		t.Fatalf("positional = %v", got)
	}
}

func TestParseArgsDoubleDashPassthrough(t *testing.T) {
	a := ParseArgs([]string{"--chat", "--", "--model", "m.gguf", "--port", "8080", "--"})
	if got := a.Extra; !reflect.DeepEqual(got, []string{"--model", "m.gguf", "--port", "8080", "--"}) {
		t.Fatalf("extra = %v", got)
	}
}

func TestParseArgsBooleanFlags(t *testing.T) {
	a := ParseArgs([]string{"--json", "--dry-run", "--no-p2p"})
	for _, name := range []string{"json", "dry-run", "no-p2p"} {
		if !HasFlag(a, name) || Flag(a, name) != "true" {
			t.Fatalf("boolean %q: HasFlag=%v value=%q", name, HasFlag(a, name), Flag(a, name))
		}
	}
	if HasFlag(a, "seed") {
		t.Fatal("seed should be absent")
	}
}

func TestHasFlagFalseValue(t *testing.T) {
	a := ParseArgs([]string{"--name=false"})
	if HasFlag(a, "name") {
		t.Fatal("--name=false must be treated as false")
	}
	b := ParseArgs([]string{"--name=true"})
	if !HasFlag(b, "name") {
		t.Fatal("--name=true must be true")
	}
	c := ParseArgs([]string{"--seeding", "--seeding=false"})
	if HasFlag(c, "seeding") {
		t.Fatal("last value wins: --seeding=false must be false")
	}
}

func TestParseDurationTable(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"90s", 90000},
		{"15m", 900000},
		{"1h30m", 5400000},
		{"2d", 172800000},
		{"5000ms", 5000},
		{"30", 30000},
		{"1.5s", 1500},
	}
	for _, c := range cases {
		got, err := ParseDuration(c.in)
		if err != nil || got != c.want {
			t.Fatalf("ParseDuration(%q) = %d, %v; want %d, nil", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "abc", "10x", "90 s", "-5s"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Fatalf("ParseDuration(%q): want error", bad)
		}
	}
}

func TestDurationFlagNeedsValue(t *testing.T) {
	a := ParseArgs([]string{"--peer-timeout"})
	_, err := durationFlag(a, "peer-timeout")
	if err == nil || err.Error() != "--peer-timeout needs a value (e.g. 30s, 15m, 1h)" {
		t.Fatalf("durationFlag err = %v", err)
	}
}

func TestValidPieceLength(t *testing.T) {
	for _, good := range []string{"16384", "65536"} {
		if _, err := validPieceLength(good); err != nil {
			t.Fatalf("validPieceLength(%q): %v", good, err)
		}
	}
	for _, bad := range []string{"16383", "20000", "true", "8192", "0"} {
		if _, err := validPieceLength(bad); err == nil {
			t.Fatalf("validPieceLength(%q): want error", bad)
		}
	}
}
