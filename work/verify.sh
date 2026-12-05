#!/usr/bin/env bash
# One-command acceptance for UID 69529 (identifier normalization pipeline,
# paired original/canonical storage, conflict rejection, 1M/3s budget and
# the four required boundary classes).
#
# Usage: bash work/verify.sh
# Logs are written next to this script as *.txt.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=env.sh
source "$HERE/env.sh"

V2="$HERE/../v2"
cd "$V2"

echo "== Go toolchain =="
go version

echo "== gofmt (new/changed files must be clean) =="
unformatted="$(gofmt -l pkg/identity pkg/handler/identity_directory.go pkg/handler/identity_test.go pkg/handler/config.go identity_e2e_test.go || true)"
if [ -n "$unformatted" ]; then
  echo "gofmt needs formatting:"
  echo "$unformatted"
  exit 1
fi
echo "gofmt clean"

# The monitoring package tests need gomock output that is git-ignored and
# normally produced by `make setup`; regenerate it if the file is absent.
if [ ! -f internal/monitoring/mock_interfaces.go ]; then
  echo "== regenerate monitoring mocks =="
  (cd internal/monitoring && "$HERE/bin/mockgen" -package monitoring -destination ./mock_interfaces.go -source=./interfaces.go)
fi

echo "== 1) identity package: boundaries, paired store, conflicts, 1M/3s gate =="
go test -count=1 -v ./pkg/identity/ 2>&1 | tee "$HERE/identity-test.txt"

echo "== 2) handler integration: conflict rejection through Bind/FindUser/FindGroup =="
go test -count=1 -v \
  -run 'TestConfigHandlerConflictLookupRejectsEverySpelling|TestConfigHandlerConflictBindIsRejectedWhileNormalBindWorks|TestConfigHandlerUniqueUnicodeSpellingMatchesCanonicalUser|TestConfigHandlerMailUPNConflictAndUniqueMatch|TestConfigHandlerZeroWidthOnlyIdentifierIsNotIndexed|TestUserDirectoryRebuildsAfterConfigReload|TestNewConfigHandlerWiresIdentityIndex' \
  ./pkg/handler/ 2>&1 | tee "$HERE/handler-identity-test.txt"

echo "== 3) full pkg + internal test suite =="
go test -count=1 ./pkg/... ./internal/... 2>&1 | tee "$HERE/go-test-all.txt"

echo "== 4) build glauth binary =="
mkdir -p bin/linuxamd64
go build -o bin/linuxamd64/glauth .

echo "== 5) real binary + real LDAP TCP end-to-end conflict check =="
GLAUTH_IDENTITY_E2E=1 go test -count=1 -run 'TestIdentityNormalizationE2E' -v -timeout 120s . 2>&1 | tee "$HERE/e2e-identity.txt"

echo "== 6) million-identifier build benchmark (single iteration) =="
go test -count=1 -bench 'BenchmarkBuildIndexOneMillion' -benchtime=1x -run '^$' ./pkg/identity/ 2>&1 | tee "$HERE/bench-1m.txt"

echo
echo "ALL VERIFICATION STEPS PASSED"
