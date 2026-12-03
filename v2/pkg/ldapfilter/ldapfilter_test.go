package ldapfilter

import (
	"errors"
	"strings"
	"testing"
)

func TestEscapeValueRFC4515(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"plain value unchanged", "alice", "alice"},
		{"asterisk", `a*b`, `a\2ab`},
		{"open paren", `a(b`, `a\28b`},
		{"close paren", `a)b`, `a\29b`},
		{"backslash", `a\b`, `a\5cb`},
		{"NUL", "a\x00b", `a\00b`},
		{"all special chars", "*()\\\x00", `\2a\28\29\5c\00`},
		{"rfc example literal star in cn", "*", `\2a`},
		{"commas and equals are ordinary value chars", "ou=eng,dc=glauth,dc=com", "ou=eng,dc=glauth,dc=com"},
		{"utf8 preserved", "张三*", "张三\\2a"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := EscapeValue(tc.input); got != tc.want {
				t.Fatalf("EscapeValue(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}

func TestBuildEqualityEscapesUntrustedTerm(t *testing.T) {
	// Class 3 (value-embedded injection): every payload a search box could
	// hand to a filter builder must round-trip as a literal assertion value
	// and produce a filter the strict parser accepts.
	payloads := []string{
		`*`,
		`*)(uid=*))(|(uid=*`,
		`admin)(|(cn=*`,
		`alice)(cn=bob`,
		`a*b*c`,
		`a(b)c`,
		`a\b`,
		"a\x00b",
		`*)(objectClass=*)`,
	}
	for _, payload := range payloads {
		filter, err := BuildEquality("cn", payload)
		if err != nil {
			t.Fatalf("BuildEquality(%q) error: %v", payload, err)
		}
		parsed, err := Parse(filter)
		if err != nil {
			t.Fatalf("built filter %q is not valid RFC 4515: %v", filter, err)
		}
		if parsed.Kind != KindEquality || parsed.Attribute != "cn" || parsed.Value != payload {
			t.Fatalf("payload %q round-trip = kind=%v attr=%q value=%q", payload, parsed.Kind, parsed.Attribute, parsed.Value)
		}
		// The escaped filter must not contain a raw structural paren/star
		// from the payload outside the wrapper.
		if strings.Count(filter, "(") != 1 || strings.Count(filter, ")") != 1 {
			t.Fatalf("escaped filter %q has unbalanced raw parentheses", filter)
		}
	}
}

func TestValidateAcceptsLegitimateFilters(t *testing.T) {
	valid := []string{
		`(cn=Babs Jensen)`,
		`(!(cn=Tim Howes))`,
		`(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))`,
		`(cn=Babs J*)`,
		`(cn=*Jensen)`,
		`(cn=*Babs*)`,
		`(objectclass=*)`,
		`(cn=hackers)`,
		`(cn=al*)`,
		`(cn=*lic*)`,
		`(memberOf=ou=superheros,ou=groups,dc=glauth,dc=com)`,
		`(&(objectClass=*)(memberOf=ou=superheros,ou=groups,dc=glauth,dc=com))`,
		`(|(cn=alice)(cn=bob))`,
		`(!(cn=alice))`,
		`(objectClass=posixGroup)`,
		`(objectclass=posixaccount)`,
		`(cn=alice\29)`, // RFC escaped ')' in a value
		`(cn=alice\28)`, // RFC escaped '('
		`(cn=alice\2a)`, // RFC escaped '*' (literal star)
		`(cn=alice\5c)`, // RFC escaped backslash
		`(cn=alice\00)`, // RFC escaped NUL
		`(cn=张三大)`,      // UTF-8 value
		`(cn = alice)`,  // tolerated operator padding (historical compatibility)
		`(cn= alice)`,   // leading space is part of the value, as before
		`(1.1=*)`,       // OID attribute
		`(cn;lang-en=Alice)`,
		`(cn:caseExactMatch:=Fred Flintstone)`,
		`(cn:dn:=Alice)`,
		`(:1.2.840.113556.1.4.803:=Alice)`,
		`(cn>=alice)`,
		`(cn<=alice)`,
		`(cn~=alice)`,
		`(&(&(cn=a)(cn=b))(|(cn=c)(cn=d)))`,
		`(user_id=42)`, // lenient schema attribute name stays compatible
		`(x-custom_attr=v)`,
	}
	for _, filter := range valid {
		if err := Validate(filter); err != nil {
			t.Errorf("Validate(%q) unexpected error: %v", filter, err)
		}
	}
}

func TestValidateRejectsInjectionClasses(t *testing.T) {
	// Class 1: structural breakout / grouping manipulation / malformed
	// grammar. Every payload must be explicitly rejected.
	structural := []string{
		``,
		`cn=alice`,
		`(cn=alice`,
		`(cn=alice))`,
		`()`,
		`(&)`,
		`(|)`,
		`(!)`,
		`(cn=alice)(cn=bob)`,
		`(cn=*))(|(cn=*`,
		`(cn=*))(|(cn=*))`,
		`(cn=alice)(objectClass=*)`,
		`(&(cn=alice))extra`,
		`(cn=alice)extra`,
		`((cn=alice`,
	}

	// Class 2: escape / special-character abuse that the lenient compiler
	// mis-parses or that would change assertion semantics.
	escapeAbuse := []string{
		`(cn=alice\)`,     // backslash followed by ')' instead of \HH
		`(cn=alice\)x)`,   // malformed escape with a raw close paren
		`(cn=alice\zz)`,   // non-hex escape
		`(cn=alice\2)`,    // truncated hex escape
		`(cn=alice(bob))`, // raw '(' inside value
		`(cn=alice)bob)`,  // raw ')' inside value
		"(cn=alice\x00)",  // literal NUL byte
		`(cn=alice\`,      // trailing lone backslash before close
	}

	for _, filter := range append(append([]string{}, structural...), escapeAbuse...) {
		err := Validate(filter)
		if err == nil {
			t.Errorf("Validate(%q) = nil, want rejection", filter)
			continue
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("Validate(%q) error = %v, want wrapping ErrInvalid", filter, err)
		}
	}
}

func TestParseDecodesEscapesAndSubstrings(t *testing.T) {
	t.Run("escaped value decoded", func(t *testing.T) {
		parsed, err := Parse(`(cn=alice\29)`)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Kind != KindEquality || parsed.Value != "alice)" {
			t.Fatalf("got kind=%v value=%q", parsed.Kind, parsed.Value)
		}
	})
	t.Run("escaped star is literal equality", func(t *testing.T) {
		parsed, err := Parse(`(cn=*\2a*)`) // RFC example: contains literal '*'
		if err != nil {
			t.Fatal(err)
		}
		// Raw structural stars surround the escaped one: initial empty,
		// any segment is the decoded "\2a" -> "*", final empty.
		if parsed.Kind != KindSubstrings {
			t.Fatalf("kind = %v, want Substrings", parsed.Kind)
		}
		if got := parsed.Substrings.Any; len(got) != 1 || got[0] != "*" {
			t.Fatalf("Any = %#v, want [*]", got)
		}
	})
	t.Run("fuzzy initial/any/final", func(t *testing.T) {
		cases := []struct {
			filter  string
			kind    Kind
			initial string
			any     []string
			final   string
		}{
			{`(cn=hack*)`, KindSubstrings, "hack", nil, ""},
			{`(cn=*hack)`, KindSubstrings, "", nil, "hack"},
			{`(cn=*hack*)`, KindSubstrings, "", []string{"hack"}, ""},
			{`(cn=*)`, KindPresent, "", nil, ""},
			{`(cn=hackers)`, KindEquality, "", nil, ""},
		}
		for _, tc := range cases {
			parsed, err := Parse(tc.filter)
			if err != nil {
				t.Fatalf("Parse(%q): %v", tc.filter, err)
			}
			if parsed.Kind != tc.kind {
				t.Errorf("Parse(%q) kind = %v, want %v", tc.filter, parsed.Kind, tc.kind)
				continue
			}
			if tc.kind == KindSubstrings {
				if got := rfc4515TestPtrStr(parsed.Substrings.Initial); got != tc.initial {
					t.Errorf("Initial = %q, want %q", got, tc.initial)
				}
				if strings.Join(parsed.Substrings.Any, ",") != strings.Join(tc.any, ",") {
					t.Errorf("Any = %v, want %v", parsed.Substrings.Any, tc.any)
				}
				if got := rfc4515TestPtrStr(parsed.Substrings.Final); got != tc.final {
					t.Errorf("Final = %q, want %q", got, tc.final)
				}
			}
		}
	})
	t.Run("logical tree", func(t *testing.T) {
		parsed, err := Parse(`(&(objectClass=posixAccount)(|(cn=a)(cn=b)))`)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Kind != KindAnd || len(parsed.Children) != 2 {
			t.Fatalf("root = %+v", parsed)
		}
		if parsed.Children[0].Kind != KindEquality || parsed.Children[0].Attribute != "objectClass" {
			t.Fatalf("first child = %+v", parsed.Children[0])
		}
		or := parsed.Children[1]
		if or.Kind != KindOr || len(or.Children) != 2 {
			t.Fatalf("or node = %+v", or)
		}
	})
}

func TestParseErrorWrapsSentinel(t *testing.T) {
	_, err := Parse(`(cn=`)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, want errors.Is ErrInvalid", err)
	}
}

func TestEscapeAttributeAndBuildEqualityRejectBadAttribute(t *testing.T) {
	if _, err := EscapeAttribute("cn"); err != nil {
		t.Fatalf("EscapeAttribute(cn): %v", err)
	}
	if _, err := EscapeAttribute(""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty attribute error = %v", err)
	}
	if _, err := BuildEquality("cn=*", "x"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("operator-smuggling attribute must be rejected, got %v", err)
	}
	filter, err := BuildEquality("uid", "a*b")
	if err != nil {
		t.Fatal(err)
	}
	if filter != "(uid=a\\2ab)" {
		t.Fatalf("BuildEquality = %q", filter)
	}
}

func rfc4515TestPtrStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
