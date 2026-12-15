// Package state locates MiniMCPs' per-user, per-project state on disk.
//
// Layout (all owner-only, 0700 dirs / 0600 files):
//
//	~/.minimcps/projects/<id>/audit/       hash-chained JSONL, one file per process
//	~/.minimcps/projects/<id>/approvals/   pending and decided approval requests
package state

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// Project is one project's state directory.
type Project struct {
	ID   string // stable id derived from the project's absolute path
	Dir  string // absolute project directory
	Root string // ~/.minimcps/projects/<id>
}

// HomeEnv overrides the state root (used by tests and CI).
const HomeEnv = "MINIMCPS_HOME"

// Root returns the MiniMCPs state root.
func Root() (string, error) {
	if v := os.Getenv(HomeEnv); v != "" {
		return filepath.Abs(v)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".minimcps"), nil
}

// Open resolves dir to its state directory, creating it if needed.
func Open(dir string) (*Project, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	sum := sha256.Sum256([]byte(abs))
	id := hex.EncodeToString(sum[:])[:16]
	root, err := Root()
	if err != nil {
		return nil, err
	}
	p := &Project{ID: id, Dir: abs, Root: filepath.Join(root, "projects", id)}
	for _, d := range []string{p.AuditDir(), p.PendingDir(), p.DecidedDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("create state dir: %w", err)
		}
	}
	return p, nil
}

func (p *Project) AuditDir() string   { return filepath.Join(p.Root, "audit") }
func (p *Project) PendingDir() string { return filepath.Join(p.Root, "approvals", "pending") }
func (p *Project) DecidedDir() string { return filepath.Join(p.Root, "approvals", "decided") }

// WriteFileAtomic writes data to path via a temp file and rename, mode 0600.
func WriteFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
