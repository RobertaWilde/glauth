# UID 69529 verification workspace

This directory holds the reproducible acceptance artifacts for the GLAuth
identifier-normalization feature. It is outside the `v2` module source tree
(the same convention used by sibling feedback tasks).

## One-command verification

```bash
bash /home/dev/feedback/uid69529/work/verify.sh
```

The script:

1. Sources `env.sh`, which pins Go 1.25.10 (`/home/dev/tools/go1.25.10`) and
   the offline module cache (`/home/dev/go/pkg/mod`), and unsets the dead
   `127.0.0.1:7890` proxy variables.
2. Checks `gofmt` on every changed/new Go file.
3. Runs `./pkg/identity` tests verbosely, including the four boundary classes
   and `TestBuildIndexOneMillionWithin3Seconds` (1M identifiers < 3 s).
4. Runs the handler integration tests for conflict rejection through
   `FindUser`/`FindGroup`/`Bind`.
5. Runs the full `go test ./pkg/... ./internal/...` suite.
6. Builds `v2/bin/linuxamd64/glauth` (git-ignored).
7. Runs `v2/identity_e2e_test.go` with `GLAUTH_IDENTITY_E2E=1`: the real
   binary serving real LDAP TCP binds for the `alice` / `aliｃe`
   (single full-width `c`, U+FF43) collision and an unaffected `bob`.
8. Runs the single-iteration million-id benchmark.

Logs are written to `identity-test.txt`, `handler-identity-test.txt`,
`go-test-all.txt`, `e2e-identity.txt`, `bench-1m.txt` and
`verify-run.log` in this directory.

## Manual reproduction with the demo config

```bash
cd /home/dev/feedback/uid69529/v2
./bin/linuxamd64/glauth -c ../work/unicode.cfg
# in another shell, using the Go client test or any LDAP client:
#   cn=alice,dc=identity,dc=test            / alice-secret      -> 49 conflict
#   cn=ali<fullwidth c>,dc=identity,dc=test / fullwidth-secret -> 49 conflict
#   cn=bob,dc=identity,dc=test              / bob-secret       -> success
```

`bin/mockgen` is the gomock generator used to (re)create the git-ignored
`internal/monitoring/mock_interfaces.go` when that file is absent.
