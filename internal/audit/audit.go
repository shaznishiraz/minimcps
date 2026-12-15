// Package audit writes a tamper-evident, append-only log of every tool call.
//
// Each process writes its own JSONL file. Every entry carries the SHA-256 of
// the previous entry and an HMAC-SHA256 over its own content, keyed by a
// secret kept in the OS keychain. Editing, removing or reordering any line
// breaks verification from that line on.
package audit

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/minimcps/minimcps/internal/secrets"
)

// Event is what happened, as recorded.
type Event struct {
	Time       time.Time `json:"time"`
	Agent      string    `json:"agent"`
	Tool       string    `json:"tool"`
	Args       string    `json:"args,omitempty"`
	Decision   string    `json:"decision"`         // auto | ask | block
	Outcome    string    `json:"outcome"`          // ok | error | denied | blocked | timeout
	ApprovalID string    `json:"approvalId,omitempty"`
	DurationMs int64     `json:"durationMs"`
	Error      string    `json:"error,omitempty"`
}

// Entry is one line of the log file.
type Entry struct {
	Seq   int64  `json:"seq"`
	Prev  string `json:"prev"`
	Event Event  `json:"event"`
	Hash  string `json:"hash"`
	MAC   string `json:"mac"`
}

const (
	genesis  = "0000000000000000000000000000000000000000000000000000000000000000"
	maxArgs  = 4096
	fileMode = 0o600
)

// Log appends entries to one file. Safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	key  []byte
	seq  int64
	prev string
	path string
}

// Open creates a new log file in dir for this process.
func Open(dir string, key []byte) (*Log, error) {
	if len(key) < 32 {
		return nil, errors.New("audit: key must be at least 32 bytes")
	}
	name := fmt.Sprintf("%s-%d.jsonl", time.Now().UTC().Format("20060102T150405.000000000Z"), os.Getpid())
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, fileMode)
	if err != nil {
		return nil, err
	}
	return &Log{f: f, key: key, prev: genesis, path: path}, nil
}

// Path returns the file being written.
func (l *Log) Path() string { return l.path }

// Append records e and flushes it to disk before returning.
func (l *Log) Append(e Event) error {
	if len(e.Args) > maxArgs {
		e.Args = e.Args[:maxArgs] + "…(truncated)"
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	en := Entry{Seq: l.seq, Prev: l.prev, Event: e}
	en.Hash, en.MAC = seal(l.key, en)
	line, err := json.Marshal(en)
	if err != nil {
		return err
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return err
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	l.prev = en.Hash
	return nil
}

// Close closes the file.
func (l *Log) Close() error { return l.f.Close() }

func seal(key []byte, en Entry) (hash, mac string) {
	body, _ := json.Marshal(struct {
		Seq   int64  `json:"seq"`
		Prev  string `json:"prev"`
		Event Event  `json:"event"`
	}{en.Seq, en.Prev, en.Event})
	h := sha256.Sum256(body)
	m := hmac.New(sha256.New, key)
	m.Write(h[:])
	return hex.EncodeToString(h[:]), hex.EncodeToString(m.Sum(nil))
}

// VerifyFile checks one log file end to end. It returns the number of good
// entries and an error naming the first bad line.
func VerifyFile(path string, key []byte) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return Verify(f, key)
}

// Verify checks a log stream.
func Verify(r io.Reader, key []byte) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	prev, n := genesis, 0
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var en Entry
		if err := json.Unmarshal(line, &en); err != nil {
			return n, fmt.Errorf("line %d: unreadable: %w", n+1, err)
		}
		if en.Seq != int64(n+1) {
			return n, fmt.Errorf("line %d: sequence %d, want %d (line removed or reordered)", n+1, en.Seq, n+1)
		}
		if en.Prev != prev {
			return n, fmt.Errorf("line %d: chain broken", n+1)
		}
		hash, mac := seal(key, en)
		if hash != en.Hash {
			return n, fmt.Errorf("line %d: content changed", n+1)
		}
		if !hmac.Equal([]byte(mac), []byte(en.MAC)) {
			return n, fmt.Errorf("line %d: signature invalid", n+1)
		}
		prev = en.Hash
		n++
	}
	return n, sc.Err()
}

// Recent returns up to limit of the newest events across all files in dir.
func Recent(dir string, limit int) ([]Event, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		return nil, err
	}
	sort.Sort(sort.Reverse(sort.StringSlice(files)))
	var out []Event
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		for i := len(lines) - 1; i >= 0 && len(out) < limit*4; i-- {
			var en Entry
			if json.Unmarshal([]byte(lines[i]), &en) == nil {
				out = append(out, en.Event)
			}
		}
		if len(out) >= limit*4 {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.After(out[j].Time) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// KeyName is the keychain entry holding the HMAC key.
const KeyName = "audit.key"

// KeyStore is the part of secrets.Store the audit key needs.
type KeyStore interface {
	Get(name string) (string, error)
	Set(name, value string) error
}

// LoadOrCreateKey fetches the HMAC key, creating a random one on first use.
func LoadOrCreateKey(s KeyStore) ([]byte, error) {
	v, err := s.Get(KeyName)
	if err == nil {
		return hex.DecodeString(v)
	}
	if !errors.Is(err, secrets.ErrNotFound) {
		// Never replace a key we failed to read: old logs would stop verifying.
		return nil, fmt.Errorf("read audit key: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := s.Set(KeyName, hex.EncodeToString(key)); err != nil {
		return nil, fmt.Errorf("store audit key: %w", err)
	}
	return key, nil
}
