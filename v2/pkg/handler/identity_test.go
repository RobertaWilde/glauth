package handler

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/glauth/glauth/v2/pkg/config"
	"github.com/glauth/glauth/v2/pkg/identity"
	"github.com/glauth/ldap"
)

const identityTestBaseDN = "dc=example,dc=com"

// fullWidthCUser is "aliｃe": the account differs from "alice" by a single
// full-width lowercase 'c' (U+FF43) - the exact incident shape.
const fullWidthCUser = "ali\uFF43e"

const fullWidthAlice = "\uFF21\uFF4C\uFF49\uFF43\uFF45" // Ａｌｉｃｅ

func identityTestBackend() config.Backend {
	return config.Backend{
		BaseDN:             identityTestBaseDN,
		NameFormatAsArray:  []string{"cn"},
		GroupFormatAsArray: []string{"ou"},
	}
}

func newIdentityTestHandler(t *testing.T, cfg *config.Config) configHandler {
	t.Helper()
	logger := zerolog.Nop()
	tracer := noop.NewTracerProvider().Tracer("identity-test")
	return configHandler{
		backend:   identityTestBackend(),
		log:       &logger,
		cfg:       cfg,
		ldohelper: NewLDAPOpsHelper(tracer),
		monitor:   disabledBindTestMonitor{},
		tracer:    tracer,
		dir:       newUserDirectory(cfg, &logger),
	}
}

func identityCollisionConfig() *config.Config {
	return &config.Config{
		Users: []config.User{
			{Name: "alice", PrimaryGroup: 5501, PassSHA256: sha256Password("pw-alice-one")},
			{Name: fullWidthCUser, PrimaryGroup: 5501, PassSHA256: sha256Password("pw-alice-two")},
			{Name: "bob", PrimaryGroup: 5501, PassSHA256: sha256Password("pw-bob")},
		},
		Groups: []config.Group{
			{Name: "admins", GIDNumber: 5501},
			{Name: "\uFF41\uFF44\uFF4D\uFF49\uFF4E\uFF53", GIDNumber: 5502}, // ａｄｍｉｎｓ
		},
	}
}

func TestConfigHandlerConflictLookupRejectsEverySpelling(t *testing.T) {
	h := newIdentityTestHandler(t, identityCollisionConfig())
	ctx := context.Background()

	for _, query := range []string{
		"alice",
		"ALICE",
		fullWidthCUser,
		fullWidthAlice,
		"ali\u200bce", // zero-width spelling of the same canonical key
	} {
		found, user, err := h.FindUser(ctx, query, false)
		if !errors.Is(err, identity.ErrConflict) {
			t.Errorf("FindUser(%q) err = %v, want identity.ErrConflict (found=%v user=%q)", query, err, found, user.Name)
		}
		if found {
			t.Errorf("conflicting identifier %q must not resolve to a user", query)
		}
	}

	// An unrelated, unambiguous account still resolves normally.
	found, bob, err := h.FindUser(ctx, "BOB", false)
	if err != nil || !found || bob.Name != "bob" {
		t.Fatalf("unambiguous bob lookup failed: found=%v user=%+v err=%v", found, bob, err)
	}

	// Group names go through the same conflict-aware index.
	for _, query := range []string{"admins", "ADMINS", "\uFF41\uFF44\uFF4D\uFF49\uFF4E\uFF53"} {
		foundGroup, _, err := h.FindGroup(ctx, query)
		if !errors.Is(err, identity.ErrConflict) {
			t.Errorf("FindGroup(%q) err = %v, want ErrConflict (found=%v)", query, err, foundGroup)
		}
		if foundGroup {
			t.Errorf("conflicting group %q must not resolve", query)
		}
	}

	// Both colliding rows are retained verbatim and marked.
	rows := h.dir.nameReg.Rows()
	var colliding []identity.Entry
	for _, row := range rows {
		if row.Canonical == "alice" {
			colliding = append(colliding, row)
		}
	}
	if len(colliding) != 2 {
		t.Fatalf("expected both alice rows retained, got %d: %+v", len(colliding), rows)
	}
	seenOriginals := map[string]bool{}
	for _, row := range colliding {
		if row.Status != identity.StatusConflict || row.ConflictGroup == "" {
			t.Errorf("row %q must be marked conflicted with a group id: %+v", row.Original, row)
		}
		seenOriginals[row.Original] = true
	}
	if !seenOriginals["alice"] || !seenOriginals[fullWidthCUser] {
		t.Errorf("both original spellings must be stored verbatim, got %v", seenOriginals)
	}

	reports := h.dir.ConflictReports()
	if len(reports) != 2 { // one user-name group + one group-name group
		t.Fatalf("expected 2 conflict groups across namespaces, got %d: %+v", len(reports), reports)
	}
}

func TestConfigHandlerConflictBindIsRejectedWhileNormalBindWorks(t *testing.T) {
	h := newIdentityTestHandler(t, identityCollisionConfig())
	_, server := net.Pipe()
	defer server.Close()

	bind := func(dn, password string) ldap.LDAPResultCode {
		code, bindErr := h.Bind(dn, password, server)
		if bindErr != nil {
			t.Logf("bind %s returned error: %v", dn, bindErr)
		}
		return code
	}

	// The two accounts that differ by one full-width character collide.
	// Neither may authenticate, even when presenting its own correct password:
	// the comparison is ambiguous and the system fails closed instead of
	// letting one record overwrite the other.
	if code := bind("cn=alice,dc=example,dc=com", "pw-alice-one"); code != ldap.LDAPResultInvalidCredentials {
		t.Errorf("ascii alice bind with its own password: code=%d, want InvalidCredentials(49)", code)
	}
	if code := bind("cn="+fullWidthCUser+",dc=example,dc=com", "pw-alice-two"); code != ldap.LDAPResultInvalidCredentials {
		t.Errorf("full-width alice bind with its own password: code=%d, want InvalidCredentials(49)", code)
	}
	if code := bind("cn=ali\u200bce,dc=example,dc=com", "pw-whatever"); code != ldap.LDAPResultInvalidCredentials {
		t.Errorf("zero-width spelling bind: code=%d, want InvalidCredentials(49)", code)
	}

	// A non-colliding account keeps working with the right password and is
	// still rejected with the wrong one.
	if code := bind("cn=bob,dc=example,dc=com", "pw-bob"); code != ldap.LDAPResultSuccess {
		t.Errorf("bob correct password bind: code=%d, want Success(0)", code)
	}
	if code := bind("cn=bob,dc=example,dc=com", "wrong-password"); code != ldap.LDAPResultInvalidCredentials {
		t.Errorf("bob wrong password bind: code=%d, want InvalidCredentials(49)", code)
	}
}

func TestConfigHandlerUniqueUnicodeSpellingMatchesCanonicalUser(t *testing.T) {
	cfg := &config.Config{
		Users: []config.User{
			{Name: fullWidthAlice, PrimaryGroup: 5501, PassSHA256: sha256Password("unicode-secret")},
		},
	}
	h := newIdentityTestHandler(t, cfg)

	found, user, err := h.FindUser(context.Background(), "alice", false)
	if err != nil || !found {
		t.Fatalf("ASCII query must match the unique full-width account: found=%v err=%v", found, err)
	}
	if user.Name != fullWidthAlice {
		t.Fatalf("resolved user name = %q, want verbatim %q", user.Name, fullWidthAlice)
	}

	_, server := net.Pipe()
	defer server.Close()
	code, _ := h.Bind("cn=alice,dc=example,dc=com", "unicode-secret", server)
	if code != ldap.LDAPResultSuccess {
		t.Fatalf("normalized ASCII bind to full-width account: code=%d, want Success", code)
	}
}

func TestConfigHandlerMailUPNConflictAndUniqueMatch(t *testing.T) {
	cfg := &config.Config{
		Users: []config.User{
			{Name: "alice", Mail: "alice@example.com", PassSHA256: sha256Password("one")},
			{Name: "alice-fw", Mail: fullWidthAlice + "@example.com", PassSHA256: sha256Password("two")},
		},
	}
	h := newIdentityTestHandler(t, cfg)

	found, _, err := h.FindUser(context.Background(), "ALICE@EXAMPLE.COM", true)
	if !errors.Is(err, identity.ErrConflict) || found {
		t.Fatalf("colliding UPN lookup: found=%v err=%v, want ErrConflict", found, err)
	}

	// A single full-width mail address is reachable through its ASCII form.
	unique := &config.Config{Users: []config.User{
		{Name: "fwonly", Mail: fullWidthAlice + "@example.org"},
	}}
	hu := newIdentityTestHandler(t, unique)
	foundUnique, user, err := hu.FindUser(context.Background(), "alice@example.org", true)
	if err != nil || !foundUnique || user.Mail != fullWidthAlice+"@example.org" {
		t.Fatalf("unique normalized mail match failed: found=%v user=%+v err=%v", foundUnique, user, err)
	}
}

func TestConfigHandlerZeroWidthOnlyIdentifierIsNotIndexed(t *testing.T) {
	cfg := &config.Config{
		Users: []config.User{
			{Name: "\u200b\u200c\u200d\ufeff", PassSHA256: sha256Password("ghost")},
			{Name: "realuser", PassSHA256: sha256Password("real")},
		},
	}
	logger := zerolog.Nop()
	directory := newUserDirectory(cfg, &logger)
	tracer := noop.NewTracerProvider().Tracer("identity-empty")
	h := configHandler{
		backend:   identityTestBackend(),
		log:       &logger,
		cfg:       cfg,
		ldohelper: NewLDAPOpsHelper(tracer),
		monitor:   disabledBindTestMonitor{},
		tracer:    tracer,
		dir:       directory,
	}

	if directory.nameReg.Len() != 1 {
		t.Fatalf("only the valid identifier should be indexed, len=%d rows=%+v", directory.nameReg.Len(), directory.nameReg.Rows())
	}
	if found, _, err := h.FindUser(context.Background(), "\u200b", false); found || err != nil {
		t.Fatalf("empty-canonical query must be absent without error: found=%v err=%v", found, err)
	}
	if found, user, err := h.FindUser(context.Background(), "realuser", false); !found || err != nil || user.Name != "realuser" {
		t.Fatalf("valid user lookup failed: found=%v user=%+v err=%v", found, user, err)
	}
}

func TestUserDirectoryRebuildsAfterConfigReload(t *testing.T) {
	cfg := &config.Config{Users: []config.User{{Name: "alice"}}}
	logger := zerolog.Nop()
	directory := newUserDirectory(cfg, &logger)
	tracer := noop.NewTracerProvider().Tracer("identity-reload")
	h := configHandler{
		backend:   identityTestBackend(),
		log:       &logger,
		cfg:       cfg,
		ldohelper: NewLDAPOpsHelper(tracer),
		monitor:   disabledBindTestMonitor{},
		tracer:    tracer,
		dir:       directory,
	}

	if found, _, err := h.FindUser(context.Background(), "alice", false); !found || err != nil {
		t.Fatalf("initial lookup failed: found=%v err=%v", found, err)
	}

	// The config watcher copies a reloaded tree into the same Config struct,
	// replacing the Users slice with a new backing array.
	cfg.Users = []config.User{
		{Name: "alice"},
		{Name: fullWidthCUser},
	}
	found, _, err := h.FindUser(context.Background(), "alice", false)
	if !errors.Is(err, identity.ErrConflict) || found {
		t.Fatalf("after reload the collision must be detected: found=%v err=%v", found, err)
	}
}

func TestNewConfigHandlerWiresIdentityIndex(t *testing.T) {
	cfg := identityCollisionConfig()
	logger := zerolog.Nop()
	tracer := noop.NewTracerProvider().Tracer("identity-ctor")
	h := NewConfigHandler(
		Config(cfg),
		Logger(&logger),
		Backend(identityTestBackend()),
		LDAPHelper(NewLDAPOpsHelper(tracer)),
		Monitor(disabledBindTestMonitor{}),
		Tracer(tracer),
	)

	_, server := net.Pipe()
	defer server.Close()

	if code, _ := h.Bind("cn=bob,dc=example,dc=com", "pw-bob", server); code != ldap.LDAPResultSuccess {
		t.Fatalf("constructor-wired handler should authenticate bob, code=%d", code)
	}
	if code, _ := h.Bind("cn=alice,dc=example,dc=com", "pw-alice-one", server); code != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("constructor-wired handler should reject the collision, code=%d", code)
	}
}
