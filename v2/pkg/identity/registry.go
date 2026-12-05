package identity

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Sentinel errors returned by index resolution. Callers should use
// errors.Is to distinguish "no such identifier" from a rejected conflict.
var (
	// ErrEmptyIdentifier is returned when an identifier normalizes to the
	// empty string (for example a string containing only zero-width
	// characters or whitespace).
	ErrEmptyIdentifier = errors.New("identity: identifier normalizes to empty")
	// ErrConflict is returned when one canonical key is backed by two or more
	// distinct original spellings. Authentication must fail closed rather
	// than selecting one of the colliding rows.
	ErrConflict = errors.New("identity: canonical identifier collides across distinct originals")
	// ErrNotFound is returned by Resolve when the canonical key is absent.
	ErrNotFound = errors.New("identity: identifier not found")
)

// Status is the conflict state of a stored identifier row.
type Status string

const (
	// StatusOK marks a row whose canonical key has a single distinct original.
	StatusOK Status = "ok"
	// StatusConflict marks every row participating in a canonical collision.
	StatusConflict Status = "conflict"
)

// Pair is the mandatory structural unit: the verbatim original identifier
// together with its canonical comparison key. The original is never
// normalized in place, so audit and remediation always have the exact
// spelling that was configured or presented.
type Pair struct {
	Original  string `json:"original"`
	Canonical string `json:"canonical"`
}

// Entry is one stored row: the original/canonical pair plus indexing and
// conflict bookkeeping. Rows are append-only: a collision never replaces or
// deletes a row; all colliding rows are retained and flagged.
type Entry struct {
	Pair

	// Namespace separates identifier spaces that share the pipeline (for
	// example "user.name" and "user.mail"). The empty namespace is the
	// default used by Add/Build.
	Namespace string `json:"namespace,omitempty"`
	// Ref is an opaque caller reference (e.g. the index of the backing
	// config.User in the configuration slice).
	Ref string `json:"ref,omitempty"`
	// Index is the row's insertion order in Rows.
	Index int `json:"index"`
	// Status is StatusOK or StatusConflict.
	Status Status `json:"status"`
	// ConflictGroup is the shared identifier of the collision group; it is
	// empty for non-conflicting rows.
	ConflictGroup string `json:"conflict_group,omitempty"`
	// ConflictWith lists the other distinct original spellings in the same
	// canonical group, in first-seen order.
	ConflictWith []string `json:"conflict_with,omitempty"`
}

// Conflict describes one canonical key backed by multiple distinct originals.
type Conflict struct {
	Namespace string   `json:"namespace"`
	Canonical string   `json:"canonical"`
	GroupID   string   `json:"group_id"`
	Entries   []int    `json:"entries"`
	Originals []string `json:"originals"`
}

// Rejected records an identifier that could not be indexed.
type Rejected struct {
	Namespace string `json:"namespace"`
	Original  string `json:"original"`
	Reason    string `json:"reason"`
}

// Report is the result of a bulk Build.
type Report struct {
	// Total is the number of identifiers offered.
	Total int `json:"total"`
	// Indexed is the number of distinct original rows stored.
	Indexed int `json:"indexed"`
	// Rejected lists identifiers that failed normalization (empty canonical).
	Rejected []Rejected `json:"rejected,omitempty"`
	// Conflicts lists every canonical collision group.
	Conflicts []Conflict `json:"conflicts,omitempty"`
}

// Registry is the paired original/canonical identifier index.
//
// The hot path for a million unique identifiers keeps one primary map entry
// per canonical key; the per-key row lists and conflict reports are only
// materialized when an actual collision appears. A Registry is safe for
// concurrent use after construction; Add/Build mutate and synchronize
// internally.
type Registry struct {
	mu   sync.RWMutex
	pipe *Pipeline

	rows []*Entry

	// primary maps a canonical key to its single owning row index. For the
	// default namespace the key is the canonical string itself; named
	// namespaces use namespace+"\x00"+canonical.
	primary map[string]int
	// collisions maps a canonical key to all row indexes once the key has
	// at least two distinct originals.
	collisions map[string][]int
	// originals maps an original key to its dedup row index.
	originals map[string]int
	// conflictReports maps a canonical key to its collision report.
	conflictReports map[string]*Conflict
	groupSeq        int
}

// NewRegistry creates an empty index using the default pipeline.
func NewRegistry() *Registry {
	return NewRegistryWithPipeline(DefaultPipeline)
}

// NewRegistryWithOptions creates an empty index with a custom pipeline.
func NewRegistryWithOptions(opts Options) *Registry {
	return NewRegistryWithPipeline(NewPipeline(opts))
}

// NewRegistryWithHint creates an index pre-sized for hint identifiers, which
// matters for the million-identifier build budget.
func NewRegistryWithHint(hint int) *Registry {
	r := NewRegistry()
	if hint > 0 {
		r.primary = make(map[string]int, hint)
		r.originals = make(map[string]int, hint)
		r.collisions = make(map[string][]int)
		r.conflictReports = make(map[string]*Conflict)
		r.rows = make([]*Entry, 0, hint)
	}
	return r
}

// NewRegistryWithPipeline creates an index backed by an explicit pipeline.
func NewRegistryWithPipeline(pipe *Pipeline) *Registry {
	if pipe == nil {
		pipe = DefaultPipeline
	}
	return &Registry{
		pipe:            pipe,
		primary:         make(map[string]int),
		collisions:      make(map[string][]int),
		originals:       make(map[string]int),
		conflictReports: make(map[string]*Conflict),
	}
}

// Normalize returns the canonical key this registry would assign.
func (r *Registry) Normalize(identifier string) string {
	return r.pipe.Normalize(identifier)
}

// Add stores one identifier pair in the default namespace. Duplicate identical
// originals are idempotent and return the existing row.
func (r *Registry) Add(original string) (*Entry, error) {
	return r.AddNamed("", original, "")
}

// AddNamed stores one identifier pair in a namespace with an opaque ref.
func (r *Registry) AddNamed(namespace, original, ref string) (*Entry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.addLocked(namespace, original, ref)
}

func (r *Registry) addLocked(namespace, original, ref string) (*Entry, error) {
	canonical := r.pipe.Normalize(original)
	if canonical == "" {
		return nil, fmt.Errorf("%w: original=%q", ErrEmptyIdentifier, original)
	}

	originalKey := keyFor(namespace, original)
	if idx, ok := r.originals[originalKey]; ok {
		return r.rows[idx], nil
	}

	entry := &Entry{
		Pair: Pair{
			Original:  original,
			Canonical: canonical,
		},
		Namespace: namespace,
		Ref:       ref,
		Index:     len(r.rows),
		Status:    StatusOK,
	}
	r.rows = append(r.rows, entry)
	r.originals[originalKey] = entry.Index

	canonicalKey := keyFor(namespace, canonical)
	firstIdx, ok := r.primary[canonicalKey]
	if !ok {
		r.primary[canonicalKey] = entry.Index
		return entry, nil
	}

	// A second distinct original shares this canonical key: materialize the
	// collision group and keep every row.
	indexes := r.collisions[canonicalKey]
	if indexes == nil {
		indexes = []int{firstIdx}
	}
	indexes = append(indexes, entry.Index)
	r.collisions[canonicalKey] = indexes
	r.markConflictLocked(namespace, canonical, canonicalKey, indexes)

	return entry, nil
}

// markConflictLocked flags every row of a collision group and maintains the
// deterministic conflict report.
func (r *Registry) markConflictLocked(namespace, canonical, canonicalKey string, indexes []int) {
	originals := make([]string, 0, len(indexes))
	seen := make(map[string]bool, len(indexes))
	for _, idx := range indexes {
		original := r.rows[idx].Original
		if !seen[original] {
			seen[original] = true
			originals = append(originals, original)
		}
	}

	conflict, exists := r.conflictReports[canonicalKey]
	if !exists {
		r.groupSeq++
		conflict = &Conflict{
			Namespace: namespace,
			Canonical: canonical,
			GroupID:   fmt.Sprintf("CG-%06d", r.groupSeq),
		}
		r.conflictReports[canonicalKey] = conflict
	}
	conflict.Entries = append([]int(nil), indexes...)
	conflict.Originals = append([]string(nil), originals...)

	for _, idx := range indexes {
		row := r.rows[idx]
		row.Status = StatusConflict
		row.ConflictGroup = conflict.GroupID
		with := make([]string, 0, len(originals)-1)
		for _, original := range originals {
			if original != row.Original {
				with = append(with, original)
			}
		}
		row.ConflictWith = with
	}
}

// Build normalizes and indexes every identifier in the default namespace in a
// single locked pass and returns the aggregate report. Empty canonical keys
// are rejected and reported, never stored.
func (r *Registry) Build(identifiers []string) *Report {
	return r.BuildNamed("", identifiers, nil)
}

// BuildNamed is the bulk form with a namespace and optional refs aligned with
// identifiers (refs[i] is attached to identifiers[i]; nil refs are ignored).
func (r *Registry) BuildNamed(namespace string, identifiers []string, refs []string) *Report {
	r.mu.Lock()
	defer r.mu.Unlock()

	report := &Report{Total: len(identifiers)}
	for i, original := range identifiers {
		ref := ""
		if refs != nil && i < len(refs) {
			ref = refs[i]
		}
		if _, err := r.addLocked(namespace, original, ref); err != nil {
			report.Rejected = append(report.Rejected, Rejected{
				Namespace: namespace,
				Original:  original,
				Reason:    err.Error(),
			})
		}
	}
	report.Indexed = len(r.rows)
	report.Conflicts = r.snapshotConflictsLocked(namespace)
	return report
}

func (r *Registry) snapshotConflictsLocked(namespace string) []Conflict {
	out := make([]Conflict, 0, len(r.conflictReports))
	for key, conflict := range r.conflictReports {
		ns, _ := splitKey(key)
		if namespace != "" && ns != namespace {
			continue
		}
		out = append(out, *conflict)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Canonical < out[j].Canonical
	})
	return out
}

// Rows returns copies of every stored row in insertion order. The rows are
// retained even when flagged as conflicts.
func (r *Registry) Rows() []Entry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Entry, len(r.rows))
	for i, row := range r.rows {
		out[i] = copyEntry(row)
	}
	return out
}

// Conflicts returns copies of all collision groups, optionally filtered by
// namespace (empty namespace returns all).
func (r *Registry) Conflicts(namespace string) []Conflict {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snapshotConflictsLocked(namespace)
}

// Len returns the number of distinct stored identifier rows.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.rows)
}

// Lookup returns all rows matching the normalized query in the default
// namespace. An empty/normalizes-empty query matches nothing.
func (r *Registry) Lookup(query string) []Entry {
	return r.LookupNamed("", query)
}

// LookupNamed returns all rows matching the normalized query in a namespace.
func (r *Registry) LookupNamed(namespace, query string) []Entry {
	canonical := r.pipe.Normalize(query)
	if canonical == "" {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()

	key := keyFor(namespace, canonical)
	if indexes, ok := r.collisions[key]; ok {
		out := make([]Entry, 0, len(indexes))
		for _, idx := range indexes {
			out = append(out, copyEntry(r.rows[idx]))
		}
		return out
	}
	if idx, ok := r.primary[key]; ok {
		return []Entry{copyEntry(r.rows[idx])}
	}
	return nil
}

// Resolve returns the single unambiguous row for query. It returns
// ErrNotFound when no row matches and ErrConflict when the canonical key is
// backed by multiple distinct originals.
func (r *Registry) Resolve(query string) (*Entry, error) {
	return r.ResolveNamed("", query)
}

// ResolveNamed is the namespace-aware form of Resolve.
func (r *Registry) ResolveNamed(namespace, query string) (*Entry, error) {
	rows := r.LookupNamed(namespace, query)
	if len(rows) == 0 {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, query)
	}
	for i := range rows {
		if rows[i].Status == StatusConflict {
			return nil, fmt.Errorf("%w: canonical %q has originals %v",
				ErrConflict, rows[i].Canonical, rows[i].ConflictWith)
		}
	}
	row := rows[0]
	return &row, nil
}

// BuildIndex normalizes identifiers and builds a pre-sized paired index in one
// call. It is the entry point used by bulk import and by the million-identifier
// build budget.
func BuildIndex(identifiers []string) (*Registry, *Report) {
	registry := NewRegistryWithHint(len(identifiers))
	report := registry.Build(identifiers)
	return registry, report
}

func copyEntry(row *Entry) Entry {
	cp := *row
	if row.ConflictWith != nil {
		cp.ConflictWith = append([]string(nil), row.ConflictWith...)
	}
	return cp
}

// keyFor returns the map key for a namespace-scoped value. The default
// namespace uses the bare value so the million-id hot path avoids an extra
// concatenated string allocation per key.
func keyFor(namespace, value string) string {
	if namespace == "" {
		return value
	}
	return namespace + "\x00" + value
}

func splitKey(key string) (namespace, value string) {
	if ns, v, ok := strings.Cut(key, "\x00"); ok {
		return ns, v
	}
	return "", key
}
