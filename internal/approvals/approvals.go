// Package approvals hands tool calls to a human and waits for the answer.
//
// Agents talk to `minimcps serve` over stdio, so serve opens no port. Requests
// are files in the project's owner-only state dir; `minimcps ui` or
// `minimcps approve` writes the decision file that serve is waiting for.
package approvals

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/shaznishiraz/minimcps/internal/state"
)

// Request is what the human sees.
type Request struct {
	ID       string    `json:"id"`
	Agent    string    `json:"agent"`
	Tool     string    `json:"tool"`
	Args     string    `json:"args"`
	Preview  string    `json:"preview,omitempty"`
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires"`
	ServePID int       `json:"servePid"`
}

// Decision is the human's answer.
type Decision struct {
	ID       string    `json:"id"`
	Approved bool      `json:"approved"`
	Reason   string    `json:"reason,omitempty"`
	By       string    `json:"by"`
	At       time.Time `json:"at"`
}

// Outcome of waiting.
type Outcome string

const (
	Approved Outcome = "approved"
	Denied   Outcome = "denied"
	TimedOut Outcome = "timeout"
)

var idPattern = regexp.MustCompile(`^apr_[0-9a-f]{16}$`)

// ErrUnknown is returned when deciding an id that is not pending.
var ErrUnknown = errors.New("no pending approval with that id")

// Queue is one project's approval queue.
type Queue struct {
	p    *state.Project
	poll time.Duration
}

func New(p *state.Project) *Queue { return &Queue{p: p, poll: 200 * time.Millisecond} }

// Ask files a request and blocks until it is decided, ctx ends, or timeout.
func (q *Queue) Ask(ctx context.Context, r Request, timeout time.Duration) (Outcome, Decision, error) {
	id, err := newID()
	if err != nil {
		return "", Decision{}, err
	}
	r.ID, r.Created, r.Expires, r.ServePID = id, time.Now().UTC(), time.Now().UTC().Add(timeout), os.Getpid()
	raw, _ := json.MarshalIndent(r, "", "  ")
	pending := filepath.Join(q.p.PendingDir(), id+".json")
	if err := state.WriteFileAtomic(pending, raw); err != nil {
		return "", Decision{}, err
	}
	defer os.Remove(pending)
	decided := filepath.Join(q.p.DecidedDir(), id+".json")
	t := time.NewTicker(q.poll)
	defer t.Stop()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		if d, ok := readDecision(decided); ok {
			os.Remove(decided)
			if d.Approved {
				return Approved, d, nil
			}
			return Denied, d, nil
		}
		select {
		case <-ctx.Done():
			return TimedOut, Decision{}, ctx.Err()
		case <-deadline.C:
			return TimedOut, Decision{}, nil
		case <-t.C:
		}
	}
}

// Pending lists open requests, oldest first. Expired or orphaned files are skipped.
func (q *Queue) Pending() ([]Request, error) {
	files, err := filepath.Glob(filepath.Join(q.p.PendingDir(), "apr_*.json"))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var out []Request
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var r Request
		if json.Unmarshal(raw, &r) != nil || !idPattern.MatchString(r.ID) {
			continue
		}
		if now.After(r.Expires) {
			continue
		}
		if _, err := os.Stat(filepath.Join(q.p.DecidedDir(), r.ID+".json")); err == nil {
			continue // decided, waiting for serve to pick it up
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out, nil
}

// Decide records a human decision for a pending request.
func (q *Queue) Decide(id string, approved bool, reason, by string) error {
	if !idPattern.MatchString(id) {
		return ErrUnknown
	}
	if _, err := os.Stat(filepath.Join(q.p.PendingDir(), id+".json")); err != nil {
		return ErrUnknown
	}
	raw, _ := json.Marshal(Decision{ID: id, Approved: approved, Reason: reason, By: by, At: time.Now().UTC()})
	return state.WriteFileAtomic(filepath.Join(q.p.DecidedDir(), id+".json"), raw)
}

func readDecision(path string) (Decision, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Decision{}, false
	}
	var d Decision
	if json.Unmarshal(raw, &d) != nil {
		return Decision{}, false
	}
	return d, true
}

func newID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("approval id: %w", err)
	}
	return "apr_" + hex.EncodeToString(b), nil
}
