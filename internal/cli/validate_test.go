package cli

import (
	"math"
	"testing"
)

// TestTSNumber covers the JS Number(str) semantics used by cli.ts for
// integer flags: "16384.0", "0x1F90", exponents and Infinity/NaN literals
// parse, while "abc", "12abc", "inf" and "nan" do not.
func TestTSNumber(t *testing.T) {
	cases := []struct {
		in   string
		want float64
		ok   bool
	}{
		{"16384", 16384, true},
		{"16384.0", 16384, true},
		{"0x1F90", 8080, true},
		{"0X1f90", 8080, true},
		{"0b111", 7, true},
		{"0o17", 15, true},
		{"1e3", 1000, true},
		{" 8080 ", 8080, true},
		{"-5", -5, true},
		{"+5", 5, true},
		{"abc", 0, false},
		{"12abc", 0, false},
		{"inf", 0, false},
		{"nan", 0, false},
		{"0x", 0, false},
		{"0b12", 0, false},
		{"16384.5", 16384.5, true},
	}
	for _, tc := range cases {
		got, ok := tsNumber(tc.in)
		if ok != tc.ok {
			t.Errorf("tsNumber(%q) ok = %v, want %v", tc.in, ok, tc.ok)
			continue
		}
		if ok {
			if tc.want != 0 && got != tc.want {
				t.Errorf("tsNumber(%q) = %v, want %v", tc.in, got, tc.want)
			}
		}
	}
	if f, ok := tsNumber("Infinity"); !ok || !math.IsInf(f, 1) {
		t.Errorf("tsNumber(\"Infinity\") = %v, %v", f, ok)
	}
	if f, ok := tsNumber("NaN"); !ok || !math.IsNaN(f) {
		t.Errorf("tsNumber(\"NaN\") = %v, %v", f, ok)
	}
}

func TestTSIntRejectsNonIntegers(t *testing.T) {
	for _, bad := range []string{"16384.5", "abc", "Infinity", "NaN", "0x1.5"} {
		if _, ok := tsInt(bad); ok {
			t.Errorf("tsInt(%q) should be rejected (Number.isInteger)", bad)
		}
	}
	if n, ok := tsInt("0x1F90"); !ok || n != 8080 {
		t.Errorf("tsInt(\"0x1F90\") = %d, %v", n, ok)
	}
}

func TestNumericFlagValidatorsAcceptTSNumberForms(t *testing.T) {
	// seed/publish --piece-length
	if n, err := validPieceLength("16384.0"); err != nil || n != 16384 {
		t.Errorf("validPieceLength(\"16384.0\") = %d, %v", n, err)
	}
	if n, err := validPieceLength("0x4000"); err != nil || n != 16384 {
		t.Errorf("validPieceLength(\"0x4000\") = %d, %v", n, err)
	}
	if _, err := validPieceLength("1000"); err == nil {
		t.Error("validPieceLength(\"1000\") should fail (< 16384)")
	}
	if _, err := validPieceLength("16385"); err == nil {
		t.Error("validPieceLength(\"16385\") should fail (not power of two)")
	}
	if _, err := validPieceLength("abc"); err == nil {
		t.Error("validPieceLength(\"abc\") should fail")
	}

	// run/torznab --port
	if n, err := validPort("0x1F90"); err != nil || n != 8080 {
		t.Errorf("validPort(\"0x1F90\") = %d, %v", n, err)
	}
	if n, err := validPort("8080.0"); err != nil || n != 8080 {
		t.Errorf("validPort(\"8080.0\") = %d, %v", n, err)
	}
	if _, err := validPort("0"); err == nil {
		t.Error("validPort(\"0\") should fail")
	}
	if _, err := validPort("70000"); err == nil {
		t.Error("validPort(\"70000\") should fail")
	}
	if _, err := validPort("-1"); err == nil {
		t.Error("validPort(\"-1\") should fail")
	}

	// --limit
	if n, err := validLimit("10.0"); err != nil || n != 10 {
		t.Errorf("validLimit(\"10.0\") = %d, %v", n, err)
	}
	if _, err := validLimit("0"); err == nil {
		t.Error("validLimit(\"0\") should fail")
	}

	// import --min-seeders (TS Number() + isInteger + >= 0)
	if n, err := validMinSeeders("0x10"); err != nil || n != 16 {
		t.Errorf("validMinSeeders(\"0x10\") = %d, %v", n, err)
	}
	if _, err := validMinSeeders("0"); err != nil {
		t.Errorf("validMinSeeders(\"0\") = %v", err)
	}
	if _, err := validMinSeeders("-1"); err == nil {
		t.Error("validMinSeeders(\"-1\") should fail")
	}

	// seeders/leechers keep the strict /^\d+$/ regex (no hex/float forms).
	if _, err := validSeeders("0x10"); err == nil {
		t.Error("validSeeders(\"0x10\") should fail (regex, unlike min-seeders)")
	}
	if _, err := validSeeders("5.0"); err == nil {
		t.Error("validSeeders(\"5.0\") should fail (regex)")
	}
}