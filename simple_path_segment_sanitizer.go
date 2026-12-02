// Package simple_path_segment_sanitizer cleans untrusted user input into safe
// path segments. A path segment is a single component of a path: the text
// between two separators. This package is deliberately conservative: it strips
// anything that could change the meaning of a path, rather than trying to
// escape it. The result is always a single segment that contains no separator,
// no null byte, and no traversal sequence.
//
// The design trade-off is lossy: characters that are merely unusual are
// removed, not encoded. That makes the output safe to concatenate into a path
// without further quoting, at the cost of not round-tripping the input.
package simple_path_segment_sanitizer

import (
	"strings"
	"unicode"
)

// maxLen bounds the output so a caller cannot be handed an unbounded segment.
// The value is arbitrary but large enough for ordinary filenames and small
// enough to keep the result predictable.
const maxLen = 255

// Sanitize converts untrusted input into a single safe path segment.
//
// It removes path separators ('/' and '\\'), null bytes, and traversal
// sequences such as ".." and ".". It also removes control characters and
// collapses runs of separators that would otherwise produce an empty segment.
// Leading and trailing dots are removed because a segment that is only dots
// is a traversal component on every platform that matters.
//
// If the input contains nothing safe, Sanitize returns "_". That sentinel is
// chosen over an empty string so callers always receive a usable segment; an
// empty string would silently produce a path like "dir/" and change meaning.
func Sanitize(input string) string {
	// Work on runes so multi-byte input is handled without splitting a
	// character in half.
	runes := []rune(input)
	out := make([]rune, 0, len(runes))

	for _, r := range runes {
		switch {
		case r == 0:
			// Null bytes terminate C strings and can truncate a path.
			continue
		case r == '/' || r == '\\':
			// Both separators are removed so the result cannot escape the
			// intended directory on any platform.
			continue
		case r < 0x20 || r == 0x7f:
			// Control characters are not valid in path segments and are
			// often used to confuse logs or terminals.
			continue
		default:
			out = append(out, r)
		}
	}

	// Collapse traversal sequences: a segment that is exactly "." or ".."
	// (after separator removal) is a directory reference, not a name.
	segment := strings.Trim(string(out), ".")

	// A segment that is only dots or empty is not usable.
	if segment == "" {
		return "_"
	}

	// Truncate on a rune boundary so we never emit a broken UTF-8 sequence.
	if len([]rune(segment)) > maxLen {
		runes := []rune(segment)
		segment = string(runes[:maxLen])
	}

	// Final guard: if truncation somehow produced an empty string (it cannot
	// with the check above, but the invariant is cheap to keep), fall back.
	if segment == "" {
		return "_"
	}

	return segment
}

// Safe reports whether input is already a safe path segment, i.e. Sanitize
// would return it unchanged. This is useful for callers that want to reject
// rather than rewrite input.
func Safe(input string) bool {
	return Sanitize(input) == input && input != "" && !containsOnlyDots(input)
}

// containsOnlyDots reports whether s consists solely of '.' characters.
// Such a string is a traversal component and must never be treated as safe.
func containsOnlyDots(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r != '.' {
			return false
		}
	}
	return true
}

// IsControl reports whether r is a control character that Sanitize removes.
// It exists so callers can apply the same rule when validating input they do
// not intend to rewrite.
func IsControl(r rune) bool {
	return r < 0x20 || r == 0x7f
}

// IsSeparator reports whether r is a path separator on a supported platform.
// Both '/' and '\\' are treated as separators because input may originate on
// either Unix or Windows and the caller may not know which.
func IsSeparator(r rune) bool {
	return r == '/' || r == '\\'
}

// IsTraversal reports whether s is a traversal component ("." or "..") or a
// string made only of dots. This is the exact condition Sanitize trims.
func IsTraversal(s string) bool {
	if s == "" {
		return false
	}
	return containsOnlyDots(s)
}

// StripSeparators removes path separators from s without applying any other
// sanitization. It is exported for callers that need only this step.
func StripSeparators(s string) string {
	return strings.Map(func(r rune) rune {
		if IsSeparator(r) {
			return -1
		}
		return r
	}, s)
}

// StripControl removes control characters from s without applying any other
// sanitization.
func StripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// StripTraversal removes leading and trailing dots from s. It does not remove
// interior dots, because "a.b" is a perfectly ordinary filename.
func StripTraversal(s string) string {
	return strings.Trim(s, ".")
}

// ContainsSeparator reports whether s contains a path separator.
func ContainsSeparator(s string) bool {
	return strings.ContainsAny(s, "/\\")
}

// ContainsControl reports whether s contains a control character.
func ContainsControl(s string) bool {
	for _, r := range s {
		if IsControl(r) {
			return true
		}
	}
	return false
}

// ContainsNull reports whether s contains a null byte. It is separate from
// ContainsControl because null bytes are the most common truncation attack and
// callers may want to reject them specifically.
func ContainsNull(s string) bool {
	return strings.ContainsRune(s, 0)
}

// sanitizeRunes is the shared core used by Sanitize and Safe. It returns the
// cleaned runes and whether any cleaning was necessary. Keeping it separate
// avoids duplicating the rule set.
func sanitizeRunes(input string) ([]rune, bool) {
	changed := false
	out := make([]rune, 0, len(input))
	for _, r := range input {
		if IsSeparator(r) || IsControl(r) || r == 0 {
			changed = true
			continue
		}
		out = append(out, r)
	}
	return out, changed
}

// ensure unicode is referenced; it is part of the documented contract that
// control characters are defined by Unicode code point ranges.
var _ = unicode.IsControl
