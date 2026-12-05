# pkg/identity

Canonical identifier normalization and conflict-safe indexing for GLAuth.

Two accounts whose identifiers differ only by a full-width character, a
combining-mark sequence, case, or an invisible zero-width character used to
be compared with plain case folding, so distinct accounts could collapse to
one identity and authentication results could overwrite each other. This
package provides the comparison pipeline and the paired original/canonical
store that detects and rejects those collisions.

## Normalization pipeline

`Normalize` (or `Pipeline.Normalize` with `DefaultOptions`) applies, in order:

1. NFC: canonical decomposition plus composition, so `e` + U+0301 and the
   precomposed U+00E9 share a key.
2. NFKC: compatibility decomposition plus composition, so full-width
   `Ａｌｉｃｅ` (U+FF21...) and half-width `alice`, full-width digits and
   compatibility ligatures fold to ordinary characters.
3. Case folding: full Unicode case folding via `golang.org/x/text/cases`, so
   `ALICE`/`Alice`/`alice` compare equal. After NFKC the string is usually
   ASCII and a cheap lowercasing fast path is used.
4. Invisible-character removal: every Unicode format character (category Cf),
   covering U+200B/U+200C/U+200D, U+FEFF, U+2060, U+00AD and bidi controls
   U+202A-U+202E/U+2066-U+2069.
5. Trim: leading/trailing Unicode whitespace after NFKC maps U+3000
   ideographic space to U+0020.

The original spelling is never mutated: it is stored verbatim alongside the
canonical key in an `Entry`/`Pair`. A string whose canonical key is empty
(only zero-width/format characters or whitespace) is rejected with
`ErrEmptyIdentifier` and is not indexed.

## Paired storage and conflict rejection

`Registry` is an append-only index of `Entry` rows, each containing
`Original` and `Canonical` plus an optional `Namespace` and caller `Ref`:

- Adding the same original twice is idempotent.
- When two distinct originals normalize to the same canonical key, the group
  is a conflict: all rows are retained and every row is flagged
  `StatusConflict` with a shared `ConflictGroup` id and the sibling spellings.
  `Report.Conflicts` and `Registry.Conflicts` describe the group.
- `Resolve` returns `ErrConflict` for a conflicted key and `ErrNotFound` for
  an absent key; `Lookup` returns every retained row for a key.

The config backend wires this index in `pkg/handler/identity_directory.go`.
`ErrConflict` becomes a failed bind: LDAP 49 InvalidCredentials on the config
path and LDAP 1 OperationsError on the proxy path, so authentication fails
closed instead of selecting one colliding account. Namespaces
`user.name`, `user.mail` and `group.name` keep login names, UPNs and group
names in separate spaces while sharing one pipeline.

## Performance and boundaries

`BuildIndex`/`Registry.Build` normalize and index one million identifiers in a
single locked pass with pre-sized maps and a hot path that keeps one primary
map entry per unique canonical key; collision groups are materialized only on
a real collision. `TestBuildIndexOneMillionWithin3Seconds` enforces the 3 s
gate (about 1.0-1.4 s on the reference 8-core host under shared load; the
strict wall-clock assertion is skipped under `-race`).

The tests cover, case by case: full-width/half-width letters, digits and
spaces; precomposed versus decomposed combining sequences; zero-width space,
non-joiner, joiner, BOM, word joiner, soft hyphen and bidi marks; identifiers
that normalize to empty; pair preservation; conflict marking/retention;
idempotency; namespaces; concurrent access; and the million-id budget.
Handler-level tests live in `pkg/handler/identity_test.go`; the opt-in
binary-backed LDAP check is `v2/identity_e2e_test.go` with
`GLAUTH_IDENTITY_E2E=1`.

## Quick API sketch

```go
reg, report := identity.BuildIndex([]string{"alice", "ali\uFF43e", "bob"})
// report.Conflicts has one group for canonical "alice"; both rows are kept
// and marked conflicted.
_, err := reg.Resolve("ALICE") // errors.Is(err, identity.ErrConflict)

key := identity.Normalize("\uFF21\uFF4C\uFF49\uFF43\uFF45") // "alice"
```
