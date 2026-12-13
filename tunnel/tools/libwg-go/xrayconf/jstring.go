// wgkeybot (not upstream).

package xrayconf

import (
	"strings"
	"unicode/utf8"
)

// JNI moves strings as "modified UTF-8" (GetStringUTFChars, NewStringUTF):
// a character outside the BMP is two 3-byte surrogates instead of one 4-byte
// sequence, and NUL is C0 80. Subscriptions are full of such characters —
// providers name their servers "🇳🇱 Amsterdam" — and both directions break on
// them: Go reads the surrogates as invalid UTF-8 (U+FFFD in place of every
// flag), and NewStringUTF given a real 4-byte sequence produces garbage or,
// under CheckJNI, aborts the process.

// JavaUTF8 turns the modified UTF-8 that GetStringUTFChars hands out into
// standard UTF-8. Text that is valid UTF-8 already comes back unchanged.
func JavaUTF8(s string) string {
	if !strings.Contains(s, "\xed") && !strings.Contains(s, "\xc0\x80") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == 0xc0 && i+1 < len(s) && s[i+1] == 0x80 {
			b.WriteByte(0)
			i += 2
			continue
		}
		if hi, ok := surrogateAt(s, i); ok && hi >= 0xd800 && hi <= 0xdbff {
			if lo, ok := surrogateAt(s, i+3); ok && lo >= 0xdc00 && lo <= 0xdfff {
				b.WriteRune(0x10000 + (hi-0xd800)<<10 + (lo - 0xdc00))
				i += 6
				continue
			}
		}
		if _, ok := surrogateAt(s, i); ok {
			// A lone surrogate is no character at all.
			b.WriteRune(utf8.RuneError)
			i += 3
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// surrogateAt decodes the 3-byte encoding of a UTF-16 surrogate at s[i:].
func surrogateAt(s string, i int) (rune, bool) {
	if i+2 >= len(s) || s[i] != 0xed || s[i+1]&0xe0 != 0xa0 || s[i+2]&0xc0 != 0x80 {
		return 0, false
	}
	return rune(s[i]&0x0f)<<12 | rune(s[i+1]&0x3f)<<6 | rune(s[i+2]&0x3f), true
}

// ASCIIJSON escapes every non-ASCII character of a JSON text as \uXXXX (a
// surrogate pair above the BMP), so that NewStringUTF takes it as it is. JSON
// allows non-ASCII only inside strings, where the escape means the same
// character, so the document stays the same document.
func ASCIIJSON(b []byte) []byte {
	ascii := true
	for _, c := range b {
		if c >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return b
	}
	const hex = "0123456789abcdef"
	out := make([]byte, 0, len(b)+len(b)/4)
	esc := func(r rune) {
		out = append(out, '\\', 'u', hex[r>>12&0xf], hex[r>>8&0xf], hex[r>>4&0xf], hex[r&0xf])
	}
	for len(b) > 0 {
		if b[0] < 0x80 {
			out = append(out, b[0])
			b = b[1:]
			continue
		}
		r, n := utf8.DecodeRune(b)
		b = b[n:]
		if r >= 0x10000 {
			r -= 0x10000
			esc(0xd800 + r>>10)
			esc(0xdc00 + r&0x3ff)
			continue
		}
		esc(r)
	}
	return out
}
