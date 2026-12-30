package tokenizer

import "strings"

// hiddenTokenRune finds a zero-width, invisible, or bidirectional control
// character: the characters Trojan Source and zero-width evasion use.
func hiddenTokenRune(s string) (rune, bool) {
	for _, r := range s {
		switch {
		case r >= 0x200B && r <= 0x200F, r >= 0x202A && r <= 0x202E,
			r >= 0x2060 && r <= 0x2064, r >= 0x2066 && r <= 0x2069,
			r == 0xFEFF, r == 0x00AD, r == 0x180E:
			return r, true
		}
	}
	return 0, false
}

// tokenConfusable maps Cyrillic and Greek lookalikes to Latin, as
// chattemplate normalizes template text.
var tokenConfusable = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j',
	'ѕ': 's', 'ԁ': 'd', 'ɡ': 'g', 'һ': 'h', 'ӏ': 'l', 'ո': 'n', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C',
	'Т': 'T', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'Υ': 'Y', 'Ζ': 'Z',
}

// normalizeTokenText removes invisible characters and maps fullwidth ASCII
// and common Cyrillic and Greek lookalikes to Latin, so an instruction
// phrase matches however it was disguised.
func normalizeTokenText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if _, hidden := hiddenTokenRune(string(r)); hidden {
			continue
		}
		if r >= 0xFF01 && r <= 0xFF5E {
			r -= 0xFEE0
		}
		if l, ok := tokenConfusable[r]; ok {
			r = l
		}
		b.WriteRune(r)
	}
	return b.String()
}
