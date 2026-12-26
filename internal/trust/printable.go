package trust

import (
	"strings"
	"unicode"
)

// Printable replaces control and invisible characters, so that a requester
// cannot disguise what an approver sees.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		// Control, format (direction marks, zero width) and separator characters.
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Variation_Selector) || blank(r) {
			return '\ufffd'
		}
		return r
	}, s)
}

// blank are letters and marks that show nothing.
func blank(r rune) bool {
	switch r {
	case 0x034f, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x2800, 0x3164, 0xffa0:
		return true
	}
	return false
}
