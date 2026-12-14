package bt

import (
	"bytes"
	"testing"
)

func TestEncodePrimitives(t *testing.T) {
	cases := []struct {
		v    Value
		want string
	}{
		{Int(0), "i0e"},
		{Int(42), "i42e"},
		{Int(-7), "i-7e"},
		{Text(""), "0:"},
		{Text("spam"), "4:spam"},
		{Text("é"), "2:\xc3\xa9"},
		{RawString{Data: []byte{0xde, 0xad}}, "2:\xde\xad"},
		{List{}, "le"},
		{List{Int(1), Text("ab")}, "li1e2:abe"},
		{&Dict{}, "de"},
	}
	for _, c := range cases {
		got, err := Encode(c.v)
		if err != nil {
			t.Fatalf("Encode(%v): %v", c.v, err)
		}
		if string(got) != c.want {
			t.Errorf("Encode(%v) = %q, want %q", c.v, got, c.want)
		}
	}
}

func TestEncodeDictKeysSortedAsRawBytes(t *testing.T) {
	// insertion order b, a, Z, aa — BEP-3 sorts by raw bytes: Z, a, aa, b
	d := &Dict{}
	d.Set("b", Int(1))
	d.Set("a", Int(2))
	d.Set("Z", Int(3))
	d.Set("aa", Int(4))
	got, err := Encode(d)
	if err != nil {
		t.Fatal(err)
	}
	want := "d1:Zi3e1:ai2e2:aai4e1:bi1ee"
	if string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestEncodeRawEmittedAsIs(t *testing.T) {
	d := &Dict{}
	d.Set("pieces", Raw{Data: []byte("d4:fooe")})
	got, err := Encode(d)
	if err != nil {
		t.Fatal(err)
	}
	want := "d6:piecesd4:fooe" + "e"
	if string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestEncodeDictSetReplacesExistingKey(t *testing.T) {
	d := &Dict{}
	d.Set("a", Int(1))
	d.Set("a", Int(2))
	if len(d.Entries) != 1 {
		t.Fatalf("Set did not replace: %d entries", len(d.Entries))
	}
}

func TestBencodeRoundTrip(t *testing.T) {
	inner := &Dict{}
	inner.Set("name", Text("model.gguf"))
	inner.Set("length", Int(100000))
	inner.Set("pieces", RawString{Data: bytes.Repeat([]byte{0xde, 0xad}, 20)})
	root := &Dict{}
	root.Set("info", inner)
	root.Set("announce-list", List{List{Text("http://tracker.example/announce")}, List{Text("udp://x:1337")}})
	root.Set("meta version", Int(2))

	enc, err := Encode(root)
	if err != nil {
		t.Fatal(err)
	}
	dec, err := Decode(enc)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	re, err := Encode(dec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(enc, re) {
		t.Errorf("round-trip mismatch:\nfirst  %q\nsecond %q", enc, re)
	}
	// structural checks
	rd, ok := dec.(*Dict)
	if !ok {
		t.Fatalf("decoded %T, want *Dict", dec)
	}
	info := rd.Get("info")
	if info == nil {
		t.Fatal("decoded dict lost info key")
	}
	id := info.(*Dict)
	if got := id.Get("name"); got != Text("model.gguf") {
		t.Errorf("name = %v", got)
	}
	if got := id.Get("length"); got != Int(100000) {
		t.Errorf("length = %v", got)
	}
	if got := rd.Get("meta version"); got != Int(2) {
		t.Errorf("meta version = %v", got)
	}
}

func TestDecodeErrors(t *testing.T) {
	for _, bad := range []string{
		"",        // empty
		"i42",     // unterminated int
		"li1e",    // unterminated list
		"d3:abce", // unterminated dict
		"12:ab",   // truncated string
		"x",       // unexpected byte
		"i1ei2e",  // trailing bytes
	} {
		if _, err := Decode([]byte(bad)); err == nil {
			t.Errorf("Decode(%q) = nil error, want error", bad)
		}
	}
}
