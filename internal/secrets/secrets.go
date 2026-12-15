// Package secrets stores credentials in the OS keychain (macOS Keychain,
// Windows Credential Manager, Linux Secret Service). Secrets never touch disk
// in plain text and are never logged.
package secrets

import (
	"errors"
	"fmt"
	"sync"

	"github.com/zalando/go-keyring"
)

// Service is the keychain service name for every MiniMCPs entry.
const Service = "minimcps"

// ErrNotFound is returned when a secret does not exist.
var ErrNotFound = errors.New("secret not found")

// Store reads and writes secrets for one project.
type Store interface {
	Get(name string) (string, error)
	Set(name, value string) error
	Delete(name string) error
}

// Keychain is a Store backed by the OS keychain. Entries are namespaced by
// project id so two projects can both have "pg.password".
type Keychain struct{ ProjectID string }

func (k Keychain) account(name string) string { return k.ProjectID + "/" + name }

func (k Keychain) Get(name string) (string, error) {
	v, err := keyring.Get(Service, k.account(name))
	if errors.Is(err, keyring.ErrNotFound) {
		return "", fmt.Errorf("%w: %s (run: minimcps secret set %s)", ErrNotFound, name, name)
	}
	return v, err
}

func (k Keychain) Set(name, value string) error { return keyring.Set(Service, k.account(name), value) }

func (k Keychain) Delete(name string) error {
	err := keyring.Delete(Service, k.account(name))
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}

// Memory is an in-memory Store for tests.
type Memory struct {
	mu sync.Mutex
	m  map[string]string
}

func NewMemory() *Memory { return &Memory{m: map[string]string{}} }

func (s *Memory) Get(name string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[name]
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	return v, nil
}

func (s *Memory) Set(name, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[name] = value
	return nil
}

func (s *Memory) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, name)
	return nil
}
