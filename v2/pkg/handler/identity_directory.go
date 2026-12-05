package handler

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"sync"

	"github.com/rs/zerolog"

	"github.com/glauth/glauth/v2/pkg/config"
	"github.com/glauth/glauth/v2/pkg/identity"
)

// Namespaces keep the different identifier spaces of a configuration apart
// while sharing the same normalization pipeline and conflict machinery.
const (
	idNamespaceUser  = "user.name"
	idNamespaceMail  = "user.mail"
	idNamespaceGroup = "group.name"
)

// userDirectory is the canonical identifier index over a config.Config.
//
// Every configured user name, mail address and group name is stored as an
// original/canonical pair in an identity.Registry. When two distinct originals
// normalize to the same key (the full-width/half-width collision from the
// incident), both rows are retained and marked conflicted, and resolution of
// that key fails closed with identity.ErrConflict instead of letting the last
// configuration entry overwrite the first.
//
// The directory watches the configuration's slice headers: the config watcher
// copies a reloaded TOML tree into the same Config struct, so the indexes are
// rebuilt when the Users/Groups slices change without recreating the handler.
type userDirectory struct {
	cfg *config.Config
	log *zerolog.Logger

	mu sync.RWMutex

	nameReg  *identity.Registry
	mailReg  *identity.Registry
	groupReg *identity.Registry

	usersPtr  uintptr
	usersLen  int
	groupsPtr uintptr
	groupsLen int
}

// newUserDirectory builds the initial index for cfg. A nil logger disables
// diagnostics; callers (the handler) usually pass the server logger.
func newUserDirectory(cfg *config.Config, log *zerolog.Logger) *userDirectory {
	d := &userDirectory{cfg: cfg, log: log}
	d.rebuildLocked()
	return d
}

// refresh rebuilds the indexes when the configuration slices were replaced by
// a reload. It is cheap on the hot path: two pointer/len comparisons under a
// read-side check guarded by the write lock.
func (d *userDirectory) refresh() {
	d.mu.Lock()
	defer d.mu.Unlock()

	usersPtr := reflect.ValueOf(d.cfg.Users).Pointer()
	groupsPtr := reflect.ValueOf(d.cfg.Groups).Pointer()
	if usersPtr == d.usersPtr && len(d.cfg.Users) == d.usersLen &&
		groupsPtr == d.groupsPtr && len(d.cfg.Groups) == d.groupsLen {
		return
	}
	d.rebuildLocked()
}

// rebuildLocked (re)builds all three registries from the current config. It
// must be called with d.mu held (constructor or refresh).
func (d *userDirectory) rebuildLocked() {
	users := d.cfg.Users
	groups := d.cfg.Groups

	d.nameReg = identity.NewRegistryWithHint(len(users))
	d.mailReg = identity.NewRegistryWithHint(len(users))
	d.groupReg = identity.NewRegistryWithHint(len(groups))

	for i, user := range users {
		ref := strconv.Itoa(i)
		// An empty string means "this attribute is not set"; only non-empty
		// values are identifiers. A non-empty value that normalizes to empty
		// (e.g. a name made of zero-width characters) is rejected and logged.
		if user.Name != "" {
			d.addIdentifier(d.nameReg, idNamespaceUser, user.Name, ref)
		}
		if user.Mail != "" {
			d.addIdentifier(d.mailReg, idNamespaceMail, user.Mail, ref)
		}
	}
	for i, group := range groups {
		if group.Name != "" {
			d.addIdentifier(d.groupReg, idNamespaceGroup, group.Name, strconv.Itoa(i))
		}
	}

	d.usersPtr = reflect.ValueOf(users).Pointer()
	d.usersLen = len(users)
	d.groupsPtr = reflect.ValueOf(groups).Pointer()
	d.groupsLen = len(groups)

	d.logConflictsLocked()
}

func (d *userDirectory) addIdentifier(reg *identity.Registry, namespace, original, ref string) {
	if _, err := reg.AddNamed(namespace, original, ref); err != nil && d.log != nil {
		d.log.Warn().
			Str("namespace", namespace).
			Str("original", original).
			Err(err).
			Msg("Identifier rejected while building canonical index")
	}
}

func (d *userDirectory) logConflictsLocked() {
	if d.log == nil {
		return
	}
	for namespace, reg := range map[string]*identity.Registry{
		idNamespaceUser:  d.nameReg,
		idNamespaceMail:  d.mailReg,
		idNamespaceGroup: d.groupReg,
	} {
		for _, conflict := range reg.Conflicts(namespace) {
			d.log.Error().
				Str("namespace", namespace).
				Str("canonical", conflict.Canonical).
				Str("group", conflict.GroupID).
				Strs("originals", conflict.Originals).
				Msg("Identifier normalization conflict: distinct spellings collapse to one canonical key; matching is rejected until the configuration is fixed")
		}
	}
}

// FindUser resolves a login name (searchByUPN=false, matched against User.Name)
// or a principal address (searchByUPN=true, matched against User.Mail).
func (d *userDirectory) FindUser(userName string, searchByUPN bool) (config.User, bool, error) {
	if d == nil || d.cfg == nil {
		return config.User{}, false, nil
	}
	d.refresh()

	d.mu.RLock()
	defer d.mu.RUnlock()

	reg := d.nameReg
	namespace := idNamespaceUser
	if searchByUPN {
		reg = d.mailReg
		namespace = idNamespaceMail
	}
	return resolveIdentifier(reg, namespace, userName, d.cfg.Users)
}

// FindGroup resolves a group name through the same normalized, conflict-aware
// index.
func (d *userDirectory) FindGroup(groupName string) (config.Group, bool, error) {
	if d == nil || d.cfg == nil {
		return config.Group{}, false, nil
	}
	d.refresh()

	d.mu.RLock()
	defer d.mu.RUnlock()

	return resolveIdentifier(d.groupReg, idNamespaceGroup, groupName, d.cfg.Groups)
}

// ConflictReports returns every collision group across the user-name, mail
// and group namespaces. It is used by tests and diagnostics.
func (d *userDirectory) ConflictReports() []identity.Conflict {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var reports []identity.Conflict
	for _, reg := range []*identity.Registry{d.nameReg, d.mailReg, d.groupReg} {
		reports = append(reports, reg.Conflicts("")...)
	}
	return reports
}

// resolveIdentifier maps a normalized query to the backing config record. A
// conflicted canonical key returns identity.ErrConflict so the caller fails
// closed; an absent key returns found=false with no error, preserving the
// existing "no such user" contract.
func resolveIdentifier[T any](reg *identity.Registry, namespace, query string, records []T) (T, bool, error) {
	var zero T

	rows := reg.LookupNamed(namespace, query)
	if len(rows) == 0 {
		return zero, false, nil
	}

	for _, row := range rows {
		if row.Status != identity.StatusConflict {
			continue
		}
		spellings := append([]string{row.Original}, row.ConflictWith...)
		return zero, false, fmt.Errorf("%w: %s identifier %q collides across %d distinct originals [%s]",
			identity.ErrConflict, namespace, query, len(spellings), strings.Join(spellings, ", "))
	}

	idx, err := strconv.Atoi(rows[0].Ref)
	if err != nil || idx < 0 || idx >= len(records) {
		return zero, false, nil
	}
	return records[idx], true, nil
}
