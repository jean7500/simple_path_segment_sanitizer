package simple_path_segment_sanitizer

import (
	"strings"
	"testing"
)

func TestSanitizeRemovesSeparators(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"unix separator", "a/b", "ab"},
		{"windows separator", "a\\b", "ab"},
		{"both separators", "a/b\\c", "abc"},
		{"leading separator", "/etc/passwd", "etcpasswd"},
		{"trailing separator", "name/", "name"},
		{"only separators", "///", "_"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Sanitize(tc.input)
			if got != tc.want {
				t.Fatalf("Sanitize(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestSanitizeRemovesNullBytes(t *testing.T) {
	got := Sanitize("a\x00b")
	if got != "ab" {
		t.Fatalf("Sanitize with null byte = %q, want %q", got, "ab")
	}
	if ContainsNull(got) {
		t.Fatalf("Sanitize left a null byte: %q", got)
	}
}

func TestSanitizeRemovesControlCharacters(t *testing.T) {
	got := Sanitize("a\x01\x02b\x7f")
	if got != "ab" {
		t.Fatalf("Sanitize with control chars = %q, want %q", got, "ab")
	}
}

func TestSanitizeRemovesTraversal(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"dot dot", "..", "_"},
		{"dot", ".", "_"},
		{"dot dot slash", "../secret", "secret"},
		{"slash dot dot slash", "/../secret", "secret"},
		{"dots around name", "..name..", "name"},
		{"interior dots kept", "a.b", "a.b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Sanitize(tc.input)
			if got != tc.want {
				t.Fatalf("Sanitize(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestSanitizeEmptyAndUnsafe(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"empty", "", "_"},
		{"null only", "\x00", "_"},
		{"separators only", "//", "_"},
		{"control only", "\x01", "_"},
		{"dots only", "...", "_"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Sanitize(tc.input)
			if got != tc.want {
				t.Fatalf("Sanitize(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestSanitizeTruncatesLongInput(t *testing.T) {
	long := strings.Repeat("a", maxLen+50)
	got := Sanitize(long)
	if len([]rune(got)) != maxLen {
		t.Fatalf("Sanitize long input length = %d, want %d", len([]rune(got)), maxLen)
	}
	if got != strings.Repeat("a", maxLen) {
		t.Fatalf("Sanitize long input = %q, want %q", got, strings.Repeat("a", maxLen))
	}
}

func TestSanitizeKeepsUnicode(t *testing.T) {
	got := Sanitize("caf\u00e9")
	if got != "caf\u00e9" {
		t.Fatalf("Sanitize unicode = %q, want %q", got, "caf\u00e9")
	}
}

func TestSafe(t *testing.T) {
	if !Safe("plain") {
		t.Fatal("Safe(\"plain\") = false, want true")
	}
	if Safe("a/b") {
		t.Fatal("Safe(\"a/b\") = true, want false")
	}
	if Safe("..") {
		t.Fatal("Safe(\"..\") = true, want false")
	}
	if Safe("") {
		t.Fatal("Safe(\"\") = true, want false")
	}
	if Safe("a\x00b") {
		t.Fatal("Safe with null = true, want false")
	}
}

func TestIsControl(t *testing.T) {
	if !IsControl('\x00') {
		t.Fatal("IsControl(0) = false, want true")
	}
	if !IsControl('\x1f') {
		t.Fatal("IsControl(0x1f) = false, want true")
	}
	if !IsControl('\x7f') {
		t.Fatal("IsControl(0x7f) = false, want true")
	}
	if IsControl('a') {
		t.Fatal("IsControl('a') = true, want false")
	}
}

func TestIsSeparator(t *testing.T) {
	if !IsSeparator('/') {
		t.Fatal("IsSeparator('/') = false, want true")
	}
	if !IsSeparator('\\') {
		t.Fatal("IsSeparator('\\\\') = false, want true")
	}
	if IsSeparator('a') {
		t.Fatal("IsSeparator('a') = true, want false")
	}
}

func TestIsTraversal(t *testing.T) {
	if !IsTraversal(".") {
		t.Fatal("IsTraversal(\".\") = false, want true")
	}
	if !IsTraversal("..") {
		t.Fatal("IsTraversal(\"..\") = false, want true")
	}
	if !IsTraversal("...") {
		t.Fatal("IsTraversal(\"...\") = false, want true")
	}
	if IsTraversal("a.b") {
		t.Fatal("IsTraversal(\"a.b\") = true, want false")
	}
	if IsTraversal("") {
		t.Fatal("IsTraversal(\"\") = true, want false")
	}
}

func TestStripHelpers(t *testing.T) {
	if got := StripSeparators("a/b\\c"); got != "abc" {
		t.Fatalf("StripSeparators = %q, want %q", got, "abc")
	}
	if got := StripControl("a\x01b"); got != "ab" {
		t.Fatalf("StripControl = %q, want %q", got, "ab")
	}
	if got := StripTraversal("..name.."); got != "name" {
		t.Fatalf("StripTraversal = %q, want %q", got, "name")
	}
	if got := StripTraversal("a.b"); got != "a.b" {
		t.Fatalf("StripTraversal interior = %q, want %q", got, "a.b")
	}
}

func TestContainsHelpers(t *testing.T) {
	if !ContainsSeparator("a/b") {
		t.Fatal("ContainsSeparator(\"a/b\") = false, want true")
	}
	if ContainsSeparator("ab") {
		t.Fatal("ContainsSeparator(\"ab\") = true, want false")
	}
	if !ContainsControl("a\x01b") {
		t.Fatal("ContainsControl(\"a\\x01b\") = false, want true")
	}
	if ContainsControl("ab") {
		t.Fatal("ContainsControl(\"ab\") = true, want false")
	}
	if !ContainsNull("a\x00b") {
		t.Fatal("ContainsNull(\"a\\x00b\") = false, want true")
	}
	if ContainsNull("ab") {
		t.Fatal("ContainsNull(\"ab\") = true, want false")
	}
}
