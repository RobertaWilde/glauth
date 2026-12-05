package identity

import (
	"strings"
	"testing"
)

// These cases are the acceptance boundary list for the normalization
// pipeline: full-width/half-width pairs, combining sequences, zero-width
// characters and identifiers that normalize to empty.

func TestNormalizeFullWidthAndHalfWidth(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "full-width Latin word folds to half-width lowercase",
			input: "\uFF21\uFF4C\uFF49\uFF43\uFF45", // Ａｌｉｃｅ
			want:  "alice",
		},
		{
			name:  "half-width uppercase folds to lowercase",
			input: "ALICE",
			want:  "alice",
		},
		{
			name:  "mixed full-width and half-width",
			input: "A\uFF4C\uFF49ce", // Aｌｉce
			want:  "alice",
		},
		{
			name:  "full-width digits map to ASCII digits",
			input: "\uFF10\uFF11\uFF12\uFF13", // ０１２３
			want:  "0123",
		},
		{
			name:  "full-width space is compatibility-mapped then trimmed internally",
			input: "a\u3000b",
			want:  "a b",
		},
		{
			name:  "full-width punctuation",
			input: "\uFF08admin\uFF09", // （admin）
			want:  "(admin)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Normalize(tc.input); got != tc.want {
				t.Fatalf("Normalize(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}

	// The motivating collision: the two account spellings compare equal.
	if Normalize("alice") != Normalize("\uFF21\uFF4C\uFF49\uFF43\uFF45") {
		t.Fatal("half-width alice and full-width Ａｌｉｃｅ must share a canonical key")
	}
}

func TestNormalizeCombiningCharacters(t *testing.T) {
	cases := []struct {
		name string
		a    string
		b    string
		want string
	}{
		{
			name: "precomposed e-acute vs e + combining acute",
			a:    "\u00E9",  // é (NFC)
			b:    "e\u0301", // é as e + U+0301 (NFD)
			want: "\u00E9",
		},
		{
			name: "precomposed n-tilde vs n + combining tilde",
			a:    "\u00F1",  // ñ
			b:    "n\u0303", // n + U+0303
			want: "\u00F1",
		},
		{
			name: "capital E + acute folds to lowercase composed e-acute",
			a:    "\u00C9",  // É
			b:    "E\u0301", // E + combining acute
			want: "\u00E9",
		},
		{
			name: "café with mixed composition",
			a:    "caf\u00E9",
			b:    "cafe\u0301",
			want: "caf\u00E9",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			na := Normalize(tc.a)
			nb := Normalize(tc.b)
			if na != tc.want {
				t.Errorf("Normalize(%q) = %q, want %q", tc.a, na, tc.want)
			}
			if nb != tc.want {
				t.Errorf("Normalize(%q) = %q, want %q", tc.b, nb, tc.want)
			}
			if na != nb {
				t.Errorf("equivalent sequences diverged: %q vs %q", na, nb)
			}
		})
	}
}

func TestNormalizeZeroWidthCharacters(t *testing.T) {
	variants := map[string]string{
		"zero width space U+200B":       "ali\u200bce",
		"zero width non-joiner U+200C":  "al\u200cice",
		"zero width joiner U+200D":      "ali\u200dce",
		"byte order mark U+FEFF":        "al\uFEFFice",
		"word joiner U+2060":            "ali\u2060ce",
		"soft hyphen U+00AD":            "ali\u00adce",
		"right-to-left mark U+200F":     "al\u200fice",
		"right-to-left override U+202E": "al\u202eice",
	}

	for name, input := range variants {
		t.Run(name, func(t *testing.T) {
			if got := Normalize(input); got != "alice" {
				t.Fatalf("Normalize(%q) = %q, want %q", input, got, "alice")
			}
		})
	}

	// Invisible characters interleaved with a full-width spelling are removed
	// after the compatibility stage.
	combined := "\uFF21\u200b\uFF4C\u200c\uFF49\u200d\uFF43\uFEFF\uFF45"
	if got := Normalize(combined); got != "alice" {
		t.Fatalf("full-width + zero-width mixture = %q, want alice", got)
	}
}

func TestNormalizeEmptyAfterNormalization(t *testing.T) {
	emptyInputs := []string{
		"",
		"\u200b",                               // single ZWSP
		"\u200b\u200c\u200d\ufeff\u2060\u00ad", // only invisible format chars
		"   ",                                  // plain whitespace
		"\u3000\u3000",                         // full-width ideographic spaces
		"\u200b \u200c",                        // invisible chars around a space
		"\u202e\u2066\u2069",                   // bidi controls
	}
	for _, input := range emptyInputs {
		if got := Normalize(input); got != "" {
			t.Errorf("Normalize(%q) = %q, want empty canonical key", input, got)
		}
	}

	// A visible identifier surrounded by whitespace is trimmed but kept.
	if got := Normalize("  alice  "); got != "alice" {
		t.Errorf("trimmed identifier = %q, want alice", got)
	}
}

func TestPipelineStagesAreIndividuallyOptional(t *testing.T) {
	fullWidthA := "\uFF21" // Ａ

	// NFC alone is canonical-only: it must not perform the compatibility
	// decomposition that turns full-width A into ASCII A.
	nfcOnly := NormalizeWithOptions(fullWidthA, Options{NFC: true})
	if nfcOnly != fullWidthA {
		t.Fatalf("NFC-only must preserve full-width form, got %q", nfcOnly)
	}

	// NFKC (with folding and stripping) is the stage that collapses it.
	nfkc := NormalizeWithOptions(fullWidthA, Options{
		NFKC: true, CaseFold: true,
	})
	if nfkc != "a" {
		t.Fatalf("NFKC+fold of full-width A = %q, want a", nfkc)
	}

	// Without case folding an ASCII uppercase input stays uppercase.
	noFold := NormalizeWithOptions("ALICE", Options{
		NFC: true, NFKC: true, StripInvisible: true, TrimSpace: true,
	})
	if noFold != "ALICE" {
		t.Fatalf("pipeline without case fold = %q, want ALICE", noFold)
	}

	// Without invisible removal the zero-width rune survives.
	noStrip := NormalizeWithOptions("a\u200bb", Options{
		NFC: true, NFKC: true, CaseFold: true,
	})
	if !strings.ContainsRune(noStrip, '\u200b') {
		t.Fatalf("pipeline without stripping should retain U+200B, got %q", noStrip)
	}
}

func TestNormalizeIsIdempotent(t *testing.T) {
	inputs := []string{
		"alice",
		"\uFF21\uFF4C\uFF49\uFF43\uFF45",
		"cafe\u0301",
		"ali\u200bce",
		"\u3000bob\u3000",
		"Stra\u00DFe", // ß case folding
		"",
	}
	for _, input := range inputs {
		once := Normalize(input)
		twice := Normalize(once)
		if once != twice {
			t.Errorf("Normalize not idempotent for %q: first %q second %q", input, once, twice)
		}
	}
}

func TestIsInvisibleClassifiesFormatCharacters(t *testing.T) {
	invisible := []rune{'\u200b', '\u200c', '\u200d', '\ufeff', '\u2060', '\u00ad', '\u202e'}
	visible := []rune{'a', 'é', '\u3000', ' ', '0', '\u0301'}
	for _, r := range invisible {
		if !IsInvisible(r) {
			t.Errorf("rune U+%04X should be invisible", r)
		}
	}
	for _, r := range visible {
		if IsInvisible(r) {
			t.Errorf("rune U+%04X should not be classified invisible", r)
		}
	}
}
