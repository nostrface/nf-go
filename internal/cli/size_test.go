package cli

import (
	"strings"
	"testing"
)

func TestParseHumanSize(t *testing.T) {
	cases := []struct {
		in   string
		want int64
		ok   bool
	}{
		{"5M", 5 * 1024 * 1024, true},
		{"1024K", 1024 * 1024, true},
		{"1.5G", 1610612736, true},
		{"500g", 500 * 1024 * 1024 * 1024, true},
		{"5MB", 5 * 1024 * 1024, true},
		{"2T", 2 * 1024 * 1024 * 1024 * 1024, true},
		{"100", 100, true},
		{"1e3", 1000, true},
		{"0x400", 1024, true},
		{" 5M ", 5 * 1024 * 1024, true},
		{"", 0, false},
		{"abc", 0, false},
		{"-5M", 0, false},
		{"0", 0, false},
		{"0M", 0, false},
		{"1.5X", 0, false},
		{"5.5", 0, false},  // not whole bytes
		{"0xB", 11, true},   // hex number form, TS Number() semantics
	}
	for _, c := range cases {
		got, err := ParseHumanSize(c.in)
		if c.ok && (err != nil || got != c.want) {
			t.Errorf("ParseHumanSize(%q) = %d, %v; want %d, nil", c.in, got, err, c.want)
		}
		if !c.ok && err == nil {
			t.Errorf("ParseHumanSize(%q) = %d, nil; want error", c.in, got)
		}
	}
}

func TestParseHumanSizeErrorMessage(t *testing.T) {
	_, err := ParseHumanSize("bogus")
	if err == nil || !strings.Contains(err.Error(), "invalid size") {
		t.Fatalf("expected 'invalid size' error, got %v", err)
	}
}
func TestParseByteRateReference(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"5M", 5 * 1024 * 1024},
		{"1024K", 1024 * 1024},
		{"10MB/s", 10 * 1024 * 1024},
		{"500K", 500 * 1024},
		{"1.5G", 1536 * 1024 * 1024},
		{"4096", 4096}, // bare number = bytes (cli.ts parseByteRate)
		{"512b", 512},
	}
	for _, c := range cases {
		got, err := ParseByteRate(c.in, "upload-limit")
		if err != nil || got != c.want {
			t.Errorf("ParseByteRate(%q) = %d, %v; want %d, nil", c.in, got, err, c.want)
		}
	}
	_, err := ParseByteRate("bogus", "upload-limit")
	if err == nil || !strings.Contains(err.Error(), `--upload-limit invalid rate "bogus" (e.g. 500K, 10M, 10MB/s)`) {
		t.Fatalf("expected reference error message, got %v", err)
	}
	_, err = ParseByteRate("0M", "upload-limit")
	if err == nil || !strings.Contains(err.Error(), "must be a positive byte rate") {
		t.Fatalf("expected positive-rate error for 0M, got %v", err)
	}
}

func TestParseDiskSizeReference(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"50G", 50 * 1024 * 1024 * 1024},
		{"200GB", 200 * 1024 * 1024 * 1024},
		{"1.5T", 1536 * 1024 * 1024 * 1024},
		{"512M", 512 * 1024 * 1024},
		{"4096B", 4096},
		{"50", 50 * 1024 * 1024 * 1024}, // bare number = GiB (pledge.ts parseDiskSize)
	}
	for _, c := range cases {
		got, err := ParseDiskSize(c.in)
		if err != nil || got != c.want {
			t.Errorf("ParseDiskSize(%q) = %d, %v; want %d, nil", c.in, got, err, c.want)
		}
	}
	_, err := ParseDiskSize("nope")
	if err == nil || !strings.Contains(err.Error(), `invalid disk size "nope"`) {
		t.Fatalf("expected invalid disk size error, got %v", err)
	}
}
