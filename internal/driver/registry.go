package driver

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

var (
	ErrNilDriver      = errors.New("driver: cannot register nil driver")
	ErrEmptyName      = errors.New("driver: driver name must not be empty")
	ErrDriverNotFound = errors.New("driver: driver not found")
)

// Registry is a thread-safe driver registry supporting live hot-reload.
type Registry struct {
	mu       sync.RWMutex
	drivers  map[string]HarnessDriver
	onChange []func()
}

// NewRegistry creates an empty driver registry.
func NewRegistry() *Registry {
	return &Registry{
		drivers: make(map[string]HarnessDriver),
	}
}

// Register adds or atomically replaces a driver by normalized lowercase name.
func (r *Registry) Register(d HarnessDriver) error {
	if d == nil {
		return ErrNilDriver
	}
	name := strings.ToLower(strings.TrimSpace(d.Name()))
	if name == "" {
		return ErrEmptyName
	}

	r.mu.Lock()
	r.drivers[name] = d
	cbs := append([]func(){}, r.onChange...)
	r.mu.Unlock()

	for _, cb := range cbs {
		cb()
	}
	return nil
}

// Unregister removes a driver by name.
func (r *Registry) Unregister(name string) bool {
	key := strings.ToLower(strings.TrimSpace(name))
	r.mu.Lock()
	_, exists := r.drivers[key]
	if exists {
		delete(r.drivers, key)
	}
	cbs := append([]func(){}, r.onChange...)
	r.mu.Unlock()

	if exists {
		for _, cb := range cbs {
			cb()
		}
	}
	return exists
}

// Get retrieves a driver by name.
func (r *Registry) Get(name string) (HarnessDriver, bool) {
	key := strings.ToLower(strings.TrimSpace(name))
	r.mu.RLock()
	d, ok := r.drivers[key]
	r.mu.RUnlock()
	return d, ok
}

// MustGet retrieves a driver or returns ErrDriverNotFound.
func (r *Registry) MustGet(name string) (HarnessDriver, error) {
	d, ok := r.Get(name)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrDriverNotFound, name)
	}
	return d, nil
}

// Names returns all registered driver names sorted alphabetically.
func (r *Registry) Names() []string {
	r.mu.RLock()
	names := make([]string, 0, len(r.drivers))
	for name := range r.drivers {
		names = append(names, name)
	}
	r.mu.RUnlock()
	sort.Strings(names)
	return names
}

// List returns all registered drivers sorted by name.
func (r *Registry) List() []HarnessDriver {
	r.mu.RLock()
	names := make([]string, 0, len(r.drivers))
	for name := range r.drivers {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]HarnessDriver, 0, len(names))
	for _, n := range names {
		out = append(out, r.drivers[n])
	}
	r.mu.RUnlock()
	return out
}

// Snapshot returns a shallow copy of the current driver map.
func (r *Registry) Snapshot() map[string]HarnessDriver {
	r.mu.RLock()
	snap := make(map[string]HarnessDriver, len(r.drivers))
	for k, v := range r.drivers {
		snap[k] = v
	}
	r.mu.RUnlock()
	return snap
}

// Reload atomically replaces a subset or all drivers matching the supplied slice.
// If replaceAll is true, drivers absent from next are removed.
func (r *Registry) Reload(next []HarnessDriver, replaceAll bool) (added, updated, removed []string, err error) {
	incoming := make(map[string]HarnessDriver, len(next))
	for _, d := range next {
		if d == nil {
			return nil, nil, nil, ErrNilDriver
		}
		name := strings.ToLower(strings.TrimSpace(d.Name()))
		if name == "" {
			return nil, nil, nil, ErrEmptyName
		}
		incoming[name] = d
	}

	r.mu.Lock()
	if replaceAll {
		for k := range r.drivers {
			if _, keep := incoming[k]; !keep {
				delete(r.drivers, k)
				removed = append(removed, k)
			}
		}
	}
	for name, d := range incoming {
		if _, exists := r.drivers[name]; exists {
			updated = append(updated, name)
		} else {
			added = append(added, name)
		}
		r.drivers[name] = d
	}
	cbs := append([]func(){}, r.onChange...)
	r.mu.Unlock()

	sort.Strings(added)
	sort.Strings(updated)
	sort.Strings(removed)

	for _, cb := range cbs {
		cb()
	}
	return added, updated, removed, nil
}

// OnChange registers a listener invoked after Register, Unregister, or Reload.
func (r *Registry) OnChange(fn func()) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.onChange = append(r.onChange, fn)
	r.mu.Unlock()
}
