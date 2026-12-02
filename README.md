# simple_path_segment_sanitizer

Cleans untrusted user input into a single safe path segment by removing separators, null bytes, and traversal sequences.

## Usage

```go
package main

import (
	"fmt"

	spss "simple_path_segment_sanitizer"
)

func main() {
	fmt.Println(spss.Sanitize("../etc/passwd")) // etcpasswd
	fmt.Println(spss.Sanitize("a/b\\c"))         // abc
	fmt.Println(spss.Sanitize("\x00"))            // _
	fmt.Println(spss.Safe("plain"))               // true
	fmt.Println(spss.Safe("a/b"))                 // false
}
```

## Why this exists

When you build a path from user input, a value like `../../etc/passwd` or `a\x00b` can escape the directory you intended or truncate the path at the null byte. Most libraries either reject such input outright or try to escape it. This package takes a third approach: it removes the dangerous characters and returns a segment that is always safe to concatenate. The trade-off is lossy output. `a/b` becomes `ab`, not `a%2Fb`. That is deliberate. The caller gets a value that needs no further quoting and cannot change the meaning of the path.

The package also exports the individual predicates and strippers (`IsSeparator`, `StripSeparators`, `ContainsNull`, and so on) so callers who want to reject rather than rewrite can apply the same rules.

## The awkward edge

A segment made only of dots, such as `..` or `...`, is a traversal component on every platform that matters. `Sanitize` trims leading and trailing dots, so `..name..` becomes `name` and `..` becomes the sentinel `_`. Interior dots are kept because `a.b` is an ordinary filename. If your input is legitimately a name that begins or ends with a dot, this package will change it; that is the cost of refusing to emit a traversal component.

## API

- `Sanitize(input string) string` — returns a safe single path segment, or `_` if nothing safe remains.
- `Safe(input string) bool` — reports whether `Sanitize` would return `input` unchanged.
- `IsControl(r rune) bool` — reports whether `r` is a control character.
- `IsSeparator(r rune) bool` — reports whether `r` is `/` or `\`.
- `IsTraversal(s string) bool` — reports whether `s` is a string of dots only.
- `StripSeparators(s string) string` — removes `/` and `\`.
- `StripControl(s string) string` — removes control characters.
- `StripTraversal(s string) string` — removes leading and trailing dots.
- `ContainsSeparator(s string) bool` — reports whether `s` contains `/` or `\`.
- `ContainsControl(s string) bool` — reports whether `s` contains a control character.
- `ContainsNull(s string) bool` — reports whether `s` contains a null byte.
