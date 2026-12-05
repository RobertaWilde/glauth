// Package identity implements the canonical normalization pipeline used when
// GLAuth compares identifiers (login names, UPNs/mail addresses and group
// names).
//
// Two spellings that are visually or canonically equivalent - a full-width
// "Ａ" versus a half-width "A", a precomposed "é" versus "e" plus a combining
// acute, or a name interleaved with zero-width format characters - must map to
// the same comparison key. The pipeline is deliberately deterministic and
// side-effect free: the original spelling is always stored separately and is
// never rewritten.
package identity

import (
	"strings"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Options toggles the stages of the normalization pipeline. The zero value is
// not usable; use DefaultOptions or NewPipeline.
type Options struct {
	// NFC applies Unicode canonical decomposition followed by canonical
	// composition. It merges equivalent combining-character sequences such as
	// "e" + U+0301 into "é".
	NFC bool
	// NFKC applies compatibility decomposition followed by canonical
	// composition. It folds full-width/half-width forms, ligatures, circled
	// and other compatibility characters to their ordinary equivalents.
	// NFKC already contains the canonical normalization performed by NFC;
	// running NFC first makes the two required stages explicit and keeps the
	// pipeline composable.
	NFKC bool
	// CaseFold applies full Unicode case folding so that "ALICE", "Alice" and
	// "alice" compare equal (and likewise for non-ASCII case pairs).
	CaseFold bool
	// StripInvisible removes Unicode format characters (category Cf), which
	// covers zero-width space/joiner/non-breaking-space, bidi controls, the
	// soft hyphen and the byte-order mark.
	StripInvisible bool
	// TrimSpace removes leading and trailing Unicode whitespace after the
	// compatibility stage has mapped ideographic space U+3000 to U+0020.
	TrimSpace bool
}

// DefaultOptions returns the full pipeline required by GLAuth identifier
// comparison: NFC, then NFKC, then case folding, invisible-character removal
// and edge whitespace trimming.
func DefaultOptions() Options {
	return Options{
		NFC:            true,
		NFKC:           true,
		CaseFold:       true,
		StripInvisible: true,
		TrimSpace:      true,
	}
}

// Pipeline is a reusable, safe-for-concurrent-use normalization pipeline.
// Reusing a Pipeline avoids rebuilding the case folder on every identifier in
// a million-entry index build.
type Pipeline struct {
	opts Options
	fold cases.Caser
}

// NewPipeline builds a pipeline from opts. Any disabled stage keeps the
// corresponding transformation out of the chain.
func NewPipeline(opts Options) *Pipeline {
	return &Pipeline{
		opts: opts,
		fold: cases.Fold(),
	}
}

// DefaultPipeline is the process-wide pipeline used by Normalize and by
// Registry constructed with NewRegistry.
var DefaultPipeline = NewPipeline(DefaultOptions())

// Normalize applies the default pipeline to identifier and returns its
// canonical comparison key. An identifier made only of invisible characters
// (or whitespace that normalizes away) yields the empty string; callers must
// treat an empty canonical key as an invalid identifier.
func Normalize(identifier string) string {
	return DefaultPipeline.Normalize(identifier)
}

// NormalizeWithOptions applies a caller-selected pipeline.
func NormalizeWithOptions(identifier string, opts Options) string {
	return NewPipeline(opts).Normalize(identifier)
}

// Normalize runs every enabled stage in the fixed order
// NFC -> NFKC -> case fold -> invisible removal -> trim.
func (p *Pipeline) Normalize(identifier string) string {
	s := identifier

	// Fast path for the overwhelmingly common ASCII identifier. NFC/NFKC are
	// identity on basic ASCII, there are no category-Cf characters below
	// U+0080, and ASCII case folding is exactly lowercasing. This keeps the
	// million-identifier build well inside its budget without touching the
	// Unicode tables.
	if p.fullPipeline() && isASCII(s) {
		return strings.ToLower(strings.TrimSpace(s))
	}

	if p.opts.NFC {
		s = norm.NFC.String(s)
	}
	if p.opts.NFKC {
		s = norm.NFKC.String(s)
	}
	if p.opts.CaseFold {
		// After compatibility normalization most identifier spellings are
		// already ASCII; lowercasing is then equivalent to full case folding
		// and far cheaper than driving the Unicode folder.
		if isASCII(s) {
			s = strings.ToLower(s)
		} else {
			s = p.fold.String(s)
		}
	}
	if p.opts.StripInvisible {
		// Category Cf has no ASCII members, so an ASCII string cannot contain
		// an invisible format character.
		if !isASCII(s) {
			s = stripInvisible(s)
		}
	}
	if p.opts.TrimSpace {
		s = strings.TrimSpace(s)
	}
	return s
}

func (p *Pipeline) fullPipeline() bool {
	return p.opts.NFC && p.opts.NFKC && p.opts.CaseFold &&
		p.opts.StripInvisible && p.opts.TrimSpace
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// stripInvisible removes every Unicode format character (category Cf). The
// scan is a single rune pass and writes into a builder only when a
// character is dropped, so ordinary ASCII identifiers incur one cheap pass
// without extra allocation in the common case.
func stripInvisible(s string) string {
	if !containsInvisible(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func containsInvisible(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

// IsInvisible reports whether r is a format/invisible character removed by
// the pipeline. It is exported for tests and for callers building their own
// validation.
func IsInvisible(r rune) bool {
	return unicode.Is(unicode.Cf, r)
}
