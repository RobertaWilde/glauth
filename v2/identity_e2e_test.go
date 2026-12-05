package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/glauth/ldap"
)

// TestIdentityNormalizationE2E runs the real glauth binary over a real LDAP
// TCP connection against a configuration containing two accounts that differ
// by one full-width character. It is opt-in because it requires a built
// binary at bin/<os>/<arch>/glauth (see glauthBinary):
//
//	GLAUTH_IDENTITY_E2E=1 go test -count=1 -run TestIdentityNormalizationE2E -v .
func TestIdentityNormalizationE2E(t *testing.T) {
	if os.Getenv("GLAUTH_IDENTITY_E2E") != "1" {
		t.Skip("set GLAUTH_IDENTITY_E2E=1 to run the binary-backed identity end-to-end check")
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()

	hash := func(password string) string {
		sum := sha256.Sum256([]byte(password))
		return hex.EncodeToString(sum[:])
	}

	// "aliｃe" differs from "alice" by a single full-width lowercase c.
	fullWidthC := "ali\uFF43e"
	config := fmt.Sprintf(`
debug = false

[ldap]
  enabled = true
  listen = "127.0.0.1:%d"
  tls = false

[ldaps]
  enabled = false

[backend]
  datastore = "config"
  baseDN = "dc=identity,dc=test"
  nameformat = "cn"
  groupformat = "ou"

[behaviors]
  LimitFailedBinds = false

[[groups]]
  name = "staff"
  gidnumber = 5501

[[users]]
  name = "alice"
  uidnumber = 5001
  primarygroup = 5501
  passsha256 = "%s"

[[users]]
  name = "%s"
  uidnumber = 5002
  primarygroup = 5501
  passsha256 = "%s"

[[users]]
  name = "bob"
  uidnumber = 5003
  primarygroup = 5501
  passsha256 = "%s"
`, port, hash("alice-secret"), fullWidthC, hash("fullwidth-secret"), hash("bob-secret"))

	configPath := filepath.Join(t.TempDir(), "identity.cfg")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	host := fmt.Sprintf("127.0.0.1:%d", port)
	svc := startSvc(t, host, glauthBinary(), "-c", configPath)
	defer stopSvc(svc)

	bindCode := func(dn, password string) int {
		conn, dialErr := ldap.Dial("tcp", host)
		if dialErr != nil {
			t.Logf("dial %s: %v", host, dialErr)
			return -1
		}
		defer conn.Close()
		if bindErr := conn.Bind(dn, password); bindErr == nil {
			return 0
		} else if ldapErr, ok := bindErr.(*ldap.Error); ok {
			return int(ldapErr.ResultCode)
		}
		return -2
	}

	const base = "dc=identity,dc=test"
	cases := []struct {
		name     string
		dn       string
		password string
		wantCode int
	}{
		{"ascii alice with own password is conflict-rejected", "cn=alice," + base, "alice-secret", 49},
		{"full-width c account with own password is conflict-rejected", "cn=" + fullWidthC + "," + base, "fullwidth-secret", 49},
		{"zero-width spelling is conflict-rejected", "cn=ali\u200bce," + base, "anything", 49},
		{"uppercase spelling is conflict-rejected", "cn=ALICE," + base, "alice-secret", 49},
		{"bob correct password binds", "cn=bob," + base, "bob-secret", 0},
		{"bob wrong password rejected", "cn=bob," + base, "wrong", 49},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := bindCode(tc.dn, tc.password); got != tc.wantCode {
				t.Fatalf("bind %s: LDAP result code = %d, want %d", tc.name, got, tc.wantCode)
			}
		})
	}
}
