package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

const fullWidthAlice = "\uFF21\uFF4C\uFF49\uFF43\uFF45" // Ａｌｉｃｅ

func TestEntryStoresOriginalAndCanonicalAsPair(t *testing.T) {
	reg := NewRegistry()
	entry, err := reg.Add(fullWidthAlice)
	if err != nil {
		t.Fatal(err)
	}

	if entry.Original != fullWidthAlice {
		t.Errorf("Original must be stored verbatim: got %q", entry.Original)
	}
	if entry.Canonical != "alice" {
		t.Errorf("Canonical = %q, want alice", entry.Canonical)
	}
	if entry.Status != StatusOK {
		t.Errorf("fresh row status = %q, want ok", entry.Status)
	}

	// The pair must survive JSON serialization as two explicit fields.
	raw, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["original"] != fullWidthAlice {
		t.Errorf("json original = %v", decoded["original"])
	}
	if decoded["canonical"] != "alice" {
		t.Errorf("json canonical = %v", decoded["canonical"])
	}
}

func TestConflictKeepsBothRowsAndMarksThem(t *testing.T) {
	reg := NewRegistry()

	first, err := reg.Add("alice")
	if err != nil {
		t.Fatal(err)
	}
	second, err := reg.Add(fullWidthAlice)
	if err != nil {
		t.Fatal(err)
	}
	third, err := reg.Add("ali\u200bce") // zero-width spelling of the same key
	if err != nil {
		t.Fatal(err)
	}

	// All rows are retained - no overwrite, no deletion.
	rows := reg.Rows()
	if len(rows) != 3 {
		t.Fatalf("expected 3 retained rows, got %d: %+v", len(rows), rows)
	}
	originals := []string{rows[0].Original, rows[1].Original, rows[2].Original}
	if originals[0] != "alice" || originals[1] != fullWidthAlice || originals[2] != "ali\u200bce" {
		t.Fatalf("originals not preserved in order: %q", originals)
	}

	groupID := rows[0].ConflictGroup
	if groupID == "" {
		t.Fatal("conflict rows must share a non-empty ConflictGroup")
	}
	for i, row := range rows {
		if row.Status != StatusConflict {
			t.Errorf("row %d (%q) status = %q, want conflict", i, row.Original, row.Status)
		}
		if row.ConflictGroup != groupID {
			t.Errorf("row %d group = %q, want shared %q", i, row.ConflictGroup, groupID)
		}
		if len(row.ConflictWith) != 2 {
			t.Errorf("row %d ConflictWith = %v, want the other two spellings", i, row.ConflictWith)
		}
	}

	conflicts := reg.Conflicts("")
	if len(conflicts) != 1 {
		t.Fatalf("expected exactly 1 conflict group, got %d: %+v", len(conflicts), conflicts)
	}
	cg := conflicts[0]
	if cg.Canonical != "alice" || cg.GroupID != groupID {
		t.Errorf("unexpected conflict report: %+v", cg)
	}
	if len(cg.Originals) != 3 || len(cg.Entries) != 3 {
		t.Errorf("conflict report must list all 3 rows/originials: %+v", cg)
	}

	// Every spelling resolves to the same ambiguous key and is rejected.
	for _, query := range []string{"alice", fullWidthAlice, "ALICE", "ali\u200bce", "\uFF21\uFF4C\uFF49\uFF43\uFF45"} {
		_, err := reg.Resolve(query)
		if !errors.Is(err, ErrConflict) {
			t.Errorf("Resolve(%q) err = %v, want ErrConflict", query, err)
		}
		matches := reg.Lookup(query)
		if len(matches) != 3 {
			t.Errorf("Lookup(%q) returned %d rows, want both/all retained rows", query, len(matches))
		}
	}

	// The pointer returned by the first Add aliases the stored row, so the
	// later collision reconciliation flips its status as well.
	if first.Status != StatusConflict {
		t.Errorf("first row should have been marked conflict after collision, got %q", first.Status)
	}
	if second.Status != StatusConflict || third.Status != StatusConflict {
		t.Error("newly added colliding rows must be marked conflict")
	}
}

func TestUnambiguousIdentifierResolves(t *testing.T) {
	reg := NewRegistry()
	if _, err := reg.Add("bob"); err != nil {
		t.Fatal(err)
	}

	entry, err := reg.Resolve("BOB")
	if err != nil {
		t.Fatalf("unambiguous normalized query must resolve: %v", err)
	}
	if entry.Original != "bob" || entry.Canonical != "bob" || entry.Status != StatusOK {
		t.Fatalf("unexpected resolved entry: %+v", entry)
	}

	if _, err := reg.Resolve("nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing identifier err = %v, want ErrNotFound", err)
	}
	if rows := reg.Lookup(""); rows != nil {
		t.Fatal("empty query must not match any row")
	}
}

func TestDuplicateOriginalIsIdempotent(t *testing.T) {
	reg := NewRegistry()
	e1, err := reg.Add("alice")
	if err != nil {
		t.Fatal(err)
	}
	e2, err := reg.Add("alice")
	if err != nil {
		t.Fatal(err)
	}
	if e1.Index != e2.Index || reg.Len() != 1 {
		t.Fatalf("identical originals must dedupe to one row: indexes %d/%d len=%d", e1.Index, e2.Index, reg.Len())
	}
}

func TestEmptyCanonicalIsRejected(t *testing.T) {
	reg := NewRegistry()
	_, err := reg.Add("\u200b\u200c\u200d\ufeff")
	if !errors.Is(err, ErrEmptyIdentifier) {
		t.Fatalf("zero-width-only add err = %v, want ErrEmptyIdentifier", err)
	}
	if reg.Len() != 0 {
		t.Fatalf("rejected identifier must not be stored, len=%d", reg.Len())
	}

	report := reg.Build([]string{"", "\u3000", "ok", "\u200b"})
	if report.Total != 4 || report.Indexed != 1 {
		t.Fatalf("report = %+v, want Total=4 Indexed=1", report)
	}
	if len(report.Rejected) != 3 {
		t.Fatalf("want 3 rejected rows, got %+v", report.Rejected)
	}
	if reg.Len() != 1 || reg.Rows()[0].Original != "ok" {
		t.Fatalf("only the valid identifier should be stored: %+v", reg.Rows())
	}
}

func TestNamespacesKeepIdentifierSpacesSeparate(t *testing.T) {
	reg := NewRegistry()
	if _, err := reg.AddNamed("user.name", "alice", "0"); err != nil {
		t.Fatal(err)
	}
	// Same canonical key in a different namespace is not a collision.
	if _, err := reg.AddNamed("user.mail", fullWidthAlice, "1"); err != nil {
		t.Fatal(err)
	}
	if conflicts := reg.Conflicts(""); len(conflicts) != 0 {
		t.Fatalf("cross-namespace canonical overlap must not conflict: %+v", conflicts)
	}
	if rows := reg.LookupNamed("user.name", "ALICE"); len(rows) != 1 {
		t.Fatalf("name namespace lookup returned %d rows", len(rows))
	}
	if rows := reg.LookupNamed("user.mail", "alice"); len(rows) != 1 {
		t.Fatalf("mail namespace lookup returned %d rows", len(rows))
	}

	// Within one namespace the full-width spelling collides with the ASCII one.
	if _, err := reg.AddNamed("user.name", fullWidthAlice, "2"); err != nil {
		t.Fatal(err)
	}
	if conflicts := reg.Conflicts("user.name"); len(conflicts) != 1 {
		t.Fatalf("same-namespace collision expected, got %+v", reg.Conflicts("user.name"))
	}
	_, err := reg.ResolveNamed("user.name", "alice")
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("namespaced resolve err = %v, want ErrConflict", err)
	}
}

func TestBuildIndexReportIncludesConflicts(t *testing.T) {
	ids := []string{"bob", "alice", fullWidthAlice, "carol"}
	reg, report := BuildIndex(ids)
	if reg.Len() != 4 {
		t.Fatalf("len = %d, want 4 distinct originals", reg.Len())
	}
	if len(report.Conflicts) != 1 || report.Conflicts[0].Canonical != "alice" {
		t.Fatalf("report conflicts = %+v", report.Conflicts)
	}
}

func TestRegistryConcurrentLookupAndAdd(t *testing.T) {
	reg := NewRegistryWithHint(200)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				id := fmt.Sprintf("g%d-user%03d", g, i)
				if _, err := reg.Add(id); err != nil {
					t.Errorf("add %s: %v", id, err)
					return
				}
				if rows := reg.Lookup(strings.ToUpper(id)); len(rows) != 1 {
					t.Errorf("lookup %s returned %d rows", id, len(rows))
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if reg.Len() != 200 {
		t.Fatalf("len = %d, want 200", reg.Len())
	}
}

// makeMillionIdentifier builds the deterministic 1,000,000-identifier input
// used by the build budget. Most ids are plain ASCII; every third id exercises
// full-width digits or a zero-width insertion so the whole pipeline runs on
// the hot path. Canonical keys stay unique per index.
func makeMillionIdentifiers(n int) []string {
	ids := make([]string, n)
	for i := 0; i < n; i++ {
		switch i % 3 {
		case 0:
			ids[i] = "user" + fullWidthDigits(i)
		case 1:
			ids[i] = "us\u200ber" + fmt.Sprintf("%07d", i)
		default:
			ids[i] = "user" + fmt.Sprintf("%07d", i) + "\u0301"
		}
	}
	return ids
}

func fullWidthDigits(n int) string {
	s := fmt.Sprintf("%07d", n)
	out := make([]rune, len(s))
	for i, r := range s {
		out[i] = r + 0xFEE0 // ASCII digit -> full-width digit
	}
	return string(out)
}

// TestBuildIndexOneMillionWithin3Seconds enforces the stated performance gate:
// normalizing and indexing one million identifiers must complete in at most
// three seconds on the evaluation machine.
func TestBuildIndexOneMillionWithin3Seconds(t *testing.T) {
	const n = 1_000_000
	ids := makeMillionIdentifiers(n)

	start := time.Now()
	reg, report := BuildIndex(ids)
	elapsed := time.Since(start)

	t.Logf("normalized+indexed %d identifiers in %s (indexed=%d rejected=%d conflictGroups=%d)",
		n, elapsed, report.Indexed, len(report.Rejected), len(report.Conflicts))

	// The 3s gate is a production (non-instrumented) throughput budget. The
	// race detector slows every map/string operation several fold, so under
	// -race we still exercise the build and report timing but do not fail the
	// wall-clock threshold.
	if raceDetectorEnabled {
		t.Log("race detector enabled: skipping the strict 3s wall-clock gate")
	} else if elapsed > 3*time.Second {
		t.Fatalf("1M identifier normalization+index build took %s; budget is 3s", elapsed)
	}
	if reg.Len() != n {
		t.Fatalf("indexed rows = %d, want %d", reg.Len(), n)
	}
	if len(report.Rejected) != 0 {
		t.Fatalf("generated identifiers must all be valid, rejected=%d", len(report.Rejected))
	}

	// Spot-check that the index is usable after the bulk build.
	for _, i := range []int{0, 1, 2, 123456, 999999} {
		rows := reg.Lookup(ids[i])
		if len(rows) != 1 {
			t.Fatalf("lookup id[%d]=%q returned %d rows", i, ids[i], len(rows))
		}
		if rows[0].Canonical != reg.Normalize(ids[i]) {
			t.Fatalf("canonical mismatch for id[%d]", i)
		}
	}
}

func BenchmarkNormalizeASCII(b *testing.B) {
	const id = "user01234567"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Normalize(id)
	}
}

func BenchmarkNormalizeUnicode(b *testing.B) {
	const id = "\uFF21\u200b\uFF4C\uFF49\u0301\uFF43\uFF45"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = Normalize(id)
	}
}

func BenchmarkBuildIndexOneMillion(b *testing.B) {
	ids := makeMillionIdentifiers(1_000_000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = BuildIndex(ids)
	}
}
