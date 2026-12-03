package handler

import (
	"context"
	"net"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace"

	"github.com/glauth/glauth/v2/internal/monitoring"
	"github.com/glauth/glauth/v2/pkg/config"
	"github.com/glauth/glauth/v2/pkg/ldapfilter"
	"github.com/glauth/ldap"
)

type filterTestMonitor struct{}

func (filterTestMonitor) SetResponseTimeMetric(map[string]string, float64) error { return nil }
func (filterTestMonitor) SetLDAPMetric(map[string]string, float64) error         { return nil }

var _ monitoring.MonitorInterface = filterTestMonitor{}

// injectionFilters collects the three classes the acceptance criteria call
// out: structural/grammar breakouts, RFC 4515 escape/special-character
// abuse, and values carrying injection payloads that must be escaped when a
// filter is constructed from user input. The first two groups are full
// filters that every Search entry point must reject explicitly; the third
// group exercises the escaper that keeps embedded input literal.
func injectionFilterGroups() map[string][]string {
	return map[string][]string{
		"structural breakout": {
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
		},
		"escape and special-char abuse": {
			`(cn=alice\)`,
			`(cn=alice\)x)`,
			`(cn=alice\zz)`,
			`(cn=alice\2)`,
			`(cn=alice(bob))`,
			`(cn=alice)bob)`,
			"(cn=alice\x00)",
			`(cn=alice\`,
		},
	}
}

func TestLDAPOpsHelperSearchRejectsInjectionFilters(t *testing.T) {
	h := &bindTestHandler{
		backend: config.Backend{
			BaseDN:             "dc=glauth,dc=com",
			NameFormatAsArray:  []string{"cn"},
			GroupFormatAsArray: []string{"ou"},
		},
		log: zerolog.Nop(),
	}
	helper := NewLDAPOpsHelper(trace.NewNoopTracerProvider().Tracer("filter-security"))

	for group, filters := range injectionFilterGroups() {
		for _, filter := range filters {
			t.Run(group+"/"+filter, func(t *testing.T) {
				conn, peer := net.Pipe()
				defer conn.Close()
				defer peer.Close()

				got, err := helper.Search(context.Background(), h, "", ldap.SearchRequest{
					BaseDN:   "dc=glauth,dc=com",
					Scope:    ldap.ScopeWholeSubtree,
					Filter:   filter,
					Controls: nil,
				}, conn)
				if err == nil {
					t.Fatalf("Search(%q) expected error, got result=%+v", filter, got)
				}
				if got.ResultCode != ldap.LDAPResultOperationsError {
					t.Fatalf("Search(%q) result code = %d, want %d (OperationsError)", filter, got.ResultCode, ldap.LDAPResultOperationsError)
				}
				if !strings.Contains(err.Error(), "invalid filter") {
					t.Fatalf("Search(%q) error = %v, want it to identify the filter rejection", filter, err)
				}
			})
		}
	}
}

func TestLDAPOpsHelperSearchLetsValidFiltersThroughGate(t *testing.T) {
	h := &bindTestHandler{
		backend: config.Backend{BaseDN: "dc=glauth,dc=com"},
		log:     zerolog.Nop(),
	}
	helper := NewLDAPOpsHelper(trace.NewNoopTracerProvider().Tracer("filter-security"))

	// Anonymous root-DSE style search with a normal presence filter: the
	// gate must accept it; the request then fails later on authorization
	// (anonymous DSE disabled), proving the filter was not rejected.
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()

	got, err := helper.Search(context.Background(), h, "", ldap.SearchRequest{
		BaseDN: "",
		Scope:  ldap.ScopeBaseObject,
		Filter: "(objectclass=*)",
	}, conn)
	if err == nil {
		t.Fatal("expected an authorization error for anonymous root search")
	}
	if got.ResultCode != ldap.LDAPResultInsufficientAccessRights {
		t.Fatalf("result code = %d, want InsufficientAccessRights(50); gate may have rejected a valid filter: %v", got.ResultCode, err)
	}
}

func TestLdapProxySearchRejectsInjectionFiltersBeforeUpstream(t *testing.T) {
	nopLog := zerolog.Nop()
	handler := ldapHandler{
		backend:  config.Backend{BaseDN: "dc=glauth,dc=com"},
		log:      &nopLog,
		lock:     &ldaplock,
		sessions: map[string]ldapSession{},
		attm:     ldapattributematcher,
		monitor:  filterTestMonitor{},
		tracer:   trace.NewNoopTracerProvider().Tracer("filter-security"),
	}

	for group, filters := range injectionFilterGroups() {
		for _, filter := range filters {
			t.Run(group+"/"+filter, func(t *testing.T) {
				conn, peer := net.Pipe()
				defer conn.Close()
				defer peer.Close()

				got, err := handler.Search("cn=serviceuser,dc=glauth,dc=com", ldap.SearchRequest{
					BaseDN: "dc=glauth,dc=com",
					Scope:  ldap.ScopeWholeSubtree,
					Filter: filter,
				}, conn)
				if err == nil {
					t.Fatalf("proxy Search(%q) expected rejection error", filter)
				}
				if got.ResultCode != ldap.LDAPResultOperationsError {
					t.Fatalf("proxy Search(%q) code = %d, want OperationsError", filter, got.ResultCode)
				}
			})
		}
	}
}

func TestOwnCloudSearchRejectsInjectionFilters(t *testing.T) {
	nopLog := zerolog.Nop()
	handler := ownCloudHandler{
		backend: config.Backend{BaseDN: "dc=glauth,dc=com"},
		log:     &nopLog,
		monitor: filterTestMonitor{},
	}

	for _, filter := range injectionFilterGroups()["structural breakout"] {
		conn, peer := net.Pipe()
		defer conn.Close()
		defer peer.Close()

		got, err := handler.Search("cn=alice,dc=glauth,dc=com", ldap.SearchRequest{
			BaseDN: "dc=glauth,dc=com",
			Scope:  ldap.ScopeWholeSubtree,
			Filter: filter,
		}, conn)
		if err == nil || got.ResultCode != ldap.LDAPResultOperationsError {
			t.Fatalf("ownCloud Search(%q) = code %d err %v, want OperationsError rejection", filter, got.ResultCode, err)
		}
	}
}

// TestInjectionTermEscapingEndToEnd documents the safe-escaping half of the
// acceptance contract: a search term carrying injection syntax, when passed
// through the RFC 4515 escaper into a constructed filter, is accepted by the
// gate and parses back to the literal term.
func TestInjectionTermEscapingEndToEnd(t *testing.T) {
	terms := []string{
		`*`,
		`*)(uid=*))(|(uid=*`,
		`alice)(cn=bob`,
		`a(b)c`,
		`a\b`,
	}
	for _, term := range terms {
		filter, err := ldapfilter.BuildEquality("cn", term)
		if err != nil {
			t.Fatal(err)
		}
		if err := ldapfilter.Validate(filter); err != nil {
			t.Fatalf("escaped filter %q rejected by gate: %v", filter, err)
		}
		parsed, err := ldapfilter.Parse(filter)
		if err != nil {
			t.Fatal(err)
		}
		if parsed.Value != term {
			t.Fatalf("term %q did not survive escaping round-trip, got %q", term, parsed.Value)
		}
	}
}
