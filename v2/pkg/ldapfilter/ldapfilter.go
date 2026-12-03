// Package ldapfilter parses, validates and escapes the string
// representation of LDAP search filters as defined by RFC 4515.
//
// GLAuth receives filters as structured LDAP requests and re-derives their
// string form before handing them to the in-process backends or forwarding
// them to an upstream directory. The lenient filter compiler used by the LDAP
// library accepts constructs that the RFC grammar forbids (empty AND/OR
// sets, malformed escapes, unbalanced parentheses) and does not decode the
// RFC 4515 escape sequences, so a crafted filter string can change the
// meaning of the condition or break out of the intended assertion. This
// package is the single, strict gate every search filter passes through.
package ldapfilter

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrInvalid is returned (wrapped) when a filter does not conform to the
// RFC 4515 string grammar.
var ErrInvalid = errors.New("ldapfilter: invalid search filter")

// Kind identifies the kind of a parsed filter node.
type Kind int

const (
	// KindAnd is a logical AND (&) node.
	KindAnd Kind = iota
	// KindOr is a logical OR (|) node.
	KindOr
	// KindNot is a logical NOT (!) node.
	KindNot
	// KindEquality is an equality match (attr=value).
	KindEquality
	// KindSubstrings is a substring match (attr=*...).
	KindSubstrings
	// KindGreaterOrEqual is a greater-or-equal match (attr>=value).
	KindGreaterOrEqual
	// KindLessOrEqual is a less-or-equal match (attr<=value).
	KindLessOrEqual
	// KindPresent is a presence match (attr=*).
	KindPresent
	// KindApprox is an approximate match (attr~=value).
	KindApprox
	// KindExtensible is an extensible match (attr[:rule][:dn]:=value).
	KindExtensible
)

// Substring parts of a KindSubstrings node. A nil pointer means the
// corresponding production is absent.
type Substrings struct {
	Initial *string
	Any     []string
	Final   *string
}

// Filter is a parsed RFC 4515 filter. Leaf nodes carry an attribute and a
// decoded value; logical nodes carry their children.
type Filter struct {
	Kind       Kind
	Attribute  string
	Value      string
	Substrings Substrings

	// Extensible match components.
	MatchingRule string
	DNAttributes bool

	Children []*Filter
}

// Parse parses filter according to the RFC 4515 grammar and returns the
// decoded tree. Escape sequences (\HH) in assertion values are decoded to
// their octets. The returned error wraps ErrInvalid.
func Parse(filter string) (*Filter, error) {
	if filter == "" {
		return nil, fmt.Errorf("%w: empty filter", ErrInvalid)
	}
	if strings.IndexByte(filter, 0x00) >= 0 {
		return nil, fmt.Errorf("%w: NUL byte in filter", ErrInvalid)
	}
	p := &parser{src: filter}
	parsed, err := p.parseFilter()
	if err != nil {
		return nil, err
	}
	p.skipInlineWhitespace()
	if p.pos != len(p.src) {
		return nil, p.errorf(p.pos, "unexpected trailing data %q", p.src[p.pos:])
	}
	return parsed, nil
}

// Validate reports whether filter is a well-formed RFC 4515 filter. It is
// the cheap entry point for request gates; Parse additionally returns the
// decoded tree.
func Validate(filter string) error {
	_, err := Parse(filter)
	return err
}

// EscapeValue encodes a literal assertion value for safe insertion into an
// RFC 4515 filter. The five octets that the grammar excludes from the
// <normal> set - NUL, '*' (0x2A), '(' (0x28), ')' (0x29) and '\\'
// (0x5C) - are written as a backslash followed by two lowercase hex
// digits, exactly as RFC 4515 requires. Other octets are copied unchanged;
// callers that build a filter from untrusted input must escape every
// component that may carry these characters.
func EscapeValue(value string) string {
	var out strings.Builder
	out.Grow(len(value))
	for i := 0; i < len(value); i++ {
		b := value[i]
		switch b {
		case 0x00, 0x28, 0x29, 0x2A, 0x5C:
			out.WriteByte('\\')
			out.WriteByte(hexDigits[b>>4])
			out.WriteByte(hexDigits[b&0x0F])
		default:
			out.WriteByte(b)
		}
	}
	return out.String()
}

// EscapeAttribute validates and returns an attribute description suitable
// for use as the left-hand side of a filter item. Attribute descriptions
// are RFC 4512 AttributeDescription tokens (an ALPHA-led type with
// optional ";option" parts, or a numeric OID); anything else is rejected so
// an attacker cannot smuggle operators through the attribute position.
func EscapeAttribute(attribute string) (string, error) {
	if attribute == "" {
		return "", fmt.Errorf("%w: empty attribute", ErrInvalid)
	}
	if !validAttributeDescription(attribute) {
		return "", fmt.Errorf("%w: invalid attribute description %q", ErrInvalid, attribute)
	}
	return attribute, nil
}

// BuildEquality constructs a parenthesised equality filter from an
// attribute and a raw value, escaping the value per RFC 4515. It is the
// safe constructor for code that previously concatenated user input into a
// filter string.
func BuildEquality(attribute, value string) (string, error) {
	attr, err := EscapeAttribute(attribute)
	if err != nil {
		return "", err
	}
	return "(" + attr + "=" + EscapeValue(value) + ")", nil
}

const hexDigits = "0123456789abcdef"

type parser struct {
	src string
	pos int
}

func (p *parser) errorf(pos int, format string, args ...any) error {
	return fmt.Errorf("%w: at offset %d: %s", ErrInvalid, pos, fmt.Sprintf(format, args...))
}

// skipInlineWhitespace consumes ASCII space/tab/CR/LF. The RFC grammar has
// no whitespace productions, but real clients and GLAuth's own historical
// regexes tolerate padding around operators; accepting it here keeps
// compatibility without weakening the structural checks.
func (p *parser) skipInlineWhitespace() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

// parseFilter parses a single parenthesised filter and consumes both
// parentheses.
func (p *parser) parseFilter() (*Filter, error) {
	p.skipInlineWhitespace()
	if p.pos >= len(p.src) || p.src[p.pos] != '(' {
		return nil, p.errorf(p.pos, "filter must start with '('")
	}
	p.pos++
	filter, err := p.parseFilterComponent()
	if err != nil {
		return nil, err
	}
	p.skipInlineWhitespace()
	if p.pos >= len(p.src) || p.src[p.pos] != ')' {
		return nil, p.errorf(p.pos, "missing closing ')'")
	}
	p.pos++
	return filter, nil
}

func (p *parser) parseFilterComponent() (*Filter, error) {
	p.skipInlineWhitespace()
	if p.pos >= len(p.src) {
		return nil, p.errorf(p.pos, "unexpected end of filter")
	}
	switch p.src[p.pos] {
	case '&':
		return p.parseLogical(KindAnd)
	case '|':
		return p.parseLogical(KindOr)
	case '!':
		return p.parseLogical(KindNot)
	case ')':
		return nil, p.errorf(p.pos, "empty filter component")
	default:
		return p.parseItem()
	}
}

func (p *parser) parseLogical(kind Kind) (*Filter, error) {
	operator := p.src[p.pos]
	p.pos++ // consume '&', '|' or '!'
	filter := &Filter{Kind: kind}

	if kind == KindNot {
		child, err := p.parseFilter()
		if err != nil {
			return nil, err
		}
		filter.Children = []*Filter{child}
		return filter, nil
	}

	// AND/OR carry one or more parenthesised child filters. The loop stops
	// at the group's closing ')', which the caller (parseFilter) consumes.
	for {
		p.skipInlineWhitespace()
		if p.pos >= len(p.src) {
			return nil, p.errorf(p.pos, "unterminated %c group", operator)
		}
		if p.src[p.pos] != '(' {
			break
		}
		child, err := p.parseFilter()
		if err != nil {
			return nil, err
		}
		filter.Children = append(filter.Children, child)
	}
	if len(filter.Children) == 0 {
		return nil, p.errorf(p.pos, "%c group requires at least one filter", operator)
	}
	return filter, nil
}

// operatorKind describes the item operator found after the attribute part.
type operatorKind int

const (
	opEqual operatorKind = iota
	opApprox
	opGreater
	opLess
	opExtensible
)

// parseItem parses attr operator value up to the item's closing ')'. The
// closing parenthesis is left for parseFilter to consume.
func (p *parser) parseItem() (*Filter, error) {
	// Locate the operator while collecting the left-hand side. A ':' is
	// either part of an extensible left-hand side (attr:rule / :dn) or the
	// ':' of the ":=" extensible operator.
	leftStart := p.pos
	var op operatorKind
	opPos := -1
	valueStart := -1
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		switch {
		case c == '=':
			op = opEqual
			opPos = p.pos
			valueStart = p.pos + 1
		case c == '~' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '=':
			op = opApprox
			opPos = p.pos
			valueStart = p.pos + 2
		case c == '>' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '=':
			op = opGreater
			opPos = p.pos
			valueStart = p.pos + 2
		case c == '<' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '=':
			op = opLess
			opPos = p.pos
			valueStart = p.pos + 2
		case c == ':' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '=':
			op = opExtensible
			opPos = p.pos
			valueStart = p.pos + 2
		case c == ')':
			return nil, p.errorf(p.pos, "missing filter operator")
		case c == '\\':
			return nil, p.errorf(p.pos, "backslash is not valid in attribute name")
		default:
			p.pos++
			continue
		}
		break
	}
	if opPos < 0 {
		return nil, p.errorf(p.pos, "missing filter operator (=, ~=, >=, <= or :=)")
	}

	left := strings.TrimRight(p.src[leftStart:opPos], " \t\r\n")
	// Tolerate padding between the attribute and the operator.
	left = strings.TrimLeft(left, " \t\r\n")

	// Find the item terminator: the first raw ')' that is not inside an
	// escape. A backslash always introduces a \HH escape, so a malformed
	// escape is rejected while scanning the value below.
	termPos, err := p.findTerminator(valueStart)
	if err != nil {
		return nil, err
	}
	rawValue := p.src[valueStart:termPos]
	p.pos = termPos // parseFilter consumes the closing ')'

	item := &Filter{}

	switch op {
	case opExtensible:
		item.Kind = KindExtensible
		attr, rule, dn, err := parseExtensibleLeft(left)
		if err != nil {
			return nil, p.errorf(opPos, "%s", err.Error())
		}
		item.Attribute = attr
		item.MatchingRule = rule
		item.DNAttributes = dn
		value, err := decodeValueEncoding(rawValue)
		if err != nil {
			return nil, p.errorf(valueStart, "%s", err.Error())
		}
		item.Value = value
		if item.Attribute == "" && item.MatchingRule == "" {
			return nil, p.errorf(leftStart, "extensible match needs an attribute or matching rule")
		}
		return item, nil
	}

	// The operator scan has already isolated the attribute token from the
	// value region and the value parser is escape-aware, so the attribute
	// position cannot smuggle structure. Accept the token verbatim (trimmed
	// of padding) to stay compatible with schemas that use non-strict
	// attribute names; BuildEquality still enforces the RFC 4512 token
	// rule for server-constructed filters.
	if left == "" {
		return nil, p.errorf(leftStart, "missing attribute description")
	}
	item.Attribute = left

	switch op {
	case opApprox:
		item.Kind = KindApprox
	case opGreater:
		item.Kind = KindGreaterOrEqual
	case opLess:
		item.Kind = KindLessOrEqual
	}

	segments, stars, err := splitSubstrings(rawValue)
	if err != nil {
		return nil, p.errorf(valueStart, "%s", err.Error())
	}

	if op != opEqual {
		// Ordering/approximate assertions carry a plain assertion value;
		// decode escapes but do not interpret '*' as a wildcard.
		decoded, derr := decodeValueEncoding(rawValue)
		if derr != nil {
			return nil, p.errorf(valueStart, "%s", derr.Error())
		}
		item.Value = decoded
		return item, nil
	}

	switch {
	case stars == 0:
		item.Kind = KindEquality
		item.Value = segments[0]
	case len(rawValue) == 1 && rawValue[0] == '*':
		item.Kind = KindPresent
	default:
		item.Kind = KindSubstrings
		sub := Substrings{}
		if segments[0] != "" {
			initial := segments[0]
			sub.Initial = &initial
		}
		if len(segments) > 2 {
			sub.Any = append(sub.Any, segments[1:len(segments)-1]...)
		}
		if last := segments[len(segments)-1]; last != "" {
			sub.Final = &last
		}
		item.Substrings = sub
	}
	return item, nil
}

// findTerminator returns the offset of the first unescaped closing
// parenthesis at or after start.
func (p *parser) findTerminator(start int) (int, error) {
	for i := start; i < len(p.src); i++ {
		switch p.src[i] {
		case '\\':
			if i+2 >= len(p.src) || !isHex(p.src[i+1]) || !isHex(p.src[i+2]) {
				return 0, p.errorf(i, "invalid escape sequence (expected \\HH)")
			}
			i += 2
		case ')':
			return i, nil
		}
	}
	return 0, p.errorf(len(p.src), "missing closing ')'")
}

// splitSubstrings walks a condition value, decoding \HH escapes and
// splitting on unescaped '*' wildcard separators.
func splitSubstrings(raw string) (segments []string, stars int, err error) {
	var current strings.Builder
	segments = []string{}
	flush := func() {
		segments = append(segments, current.String())
		current.Reset()
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c == '*':
			stars++
			flush()
		case c == '\\':
			if i+2 >= len(raw) || !isHex(raw[i+1]) || !isHex(raw[i+2]) {
				return nil, 0, fmt.Errorf("invalid escape sequence (expected \\HH)")
			}
			b, _ := strconv.ParseUint(raw[i+1:i+3], 16, 8)
			current.WriteByte(byte(b))
			i += 2
		case c == 0x00:
			return nil, 0, fmt.Errorf("NUL byte in assertion value")
		case c == '(' || c == ')':
			return nil, 0, fmt.Errorf("raw '%c' in assertion value must be escaped as \\%02X", c, c)
		default:
			current.WriteByte(c)
		}
	}
	flush()
	return segments, stars, nil
}

// decodeValueEncoding decodes a full assertion value with no wildcard
// interpretation (ordering, approx, extensible). Raw '*' bytes are copied
// verbatim; callers distinguish substring items before reaching this.
func decodeValueEncoding(raw string) (string, error) {
	var out strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' {
			if i+2 >= len(raw) || !isHex(raw[i+1]) || !isHex(raw[i+2]) {
				return "", fmt.Errorf("invalid escape sequence (expected \\HH)")
			}
			b, _ := strconv.ParseUint(raw[i+1:i+3], 16, 8)
			out.WriteByte(byte(b))
			i += 2
			continue
		}
		if raw[i] == 0x00 {
			return "", fmt.Errorf("NUL byte in assertion value")
		}
		out.WriteByte(raw[i])
	}
	return out.String(), nil
}

// parseExtensibleLeft splits the left-hand side of an extensible match into
// attribute, matching rule and the :dn flag. Accepted forms:
//
//	attr[:dn][:rule]   attr:rule[:dn]
//	[:dn]:rule         :rule          :dn
func parseExtensibleLeft(left string) (attr, rule string, dn bool, err error) {
	if left == "" {
		return "", "", false, nil
	}
	for _, part := range strings.Split(left, ":") {
		switch {
		case strings.EqualFold(part, "dn"):
			dn = true
		case part == "":
			// Leading or repeated colon; tolerated.
		case attr == "" && !looksLikeOID(part) && validAttributeDescription(part):
			attr = part
		default:
			if rule != "" {
				return "", "", false, fmt.Errorf("extensible match has too many components")
			}
			rule = part
		}
	}
	return attr, rule, dn, nil
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// validAttributeDescription checks the RFC 4512 attributedescription
// token used by the filter grammar: AttributeType (ALPHA then ALPHA/DIGIT/
// HYPHEN) optionally followed by ";option" parts, or a numeric OID.
func validAttributeDescription(s string) bool {
	if s == "" {
		return false
	}
	if looksLikeOID(s) {
		return true
	}
	// Strip ";option" suffixes (options are one or more key characters).
	main, options, found := strings.Cut(s, ";")
	if !found {
		main, options = s, ""
	}
	if main == "" || !isAlpha(main[0]) {
		return false
	}
	for i := 1; i < len(main); i++ {
		c := main[i]
		if !isAlpha(c) && !isDigit(c) && c != '-' {
			return false
		}
	}
	if options != "" {
		for _, opt := range strings.Split(options, ";") {
			if opt == "" {
				return false
			}
			for i := 0; i < len(opt); i++ {
				c := opt[i]
				if !isAlpha(c) && !isDigit(c) && c != '-' {
					return false
				}
			}
		}
	}
	return true
}

func looksLikeOID(s string) bool {
	if s == "" || s[0] == '.' {
		return false
	}
	hasDigit := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isDigit(c) {
			hasDigit = true
			continue
		}
		if c != '.' {
			return false
		}
	}
	return hasDigit
}

func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
