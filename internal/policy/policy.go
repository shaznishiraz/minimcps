// Package policy decides whether a tool call runs, waits for a human, or is
// refused.
package policy

import (
	"path"

	"github.com/shaznishiraz/minimcps/internal/config"
)

// Kind classifies what a tool does.
type Kind string

const (
	Read  Kind = "read"  // cannot change anything
	Write Kind = "write" // changes data
	Admin Kind = "admin" // changes structure or permissions; blocked unless a rule allows it
)

// Decision is the verdict for one call.
type Decision string

const (
	Auto  Decision = config.DecisionAuto
	Ask   Decision = config.DecisionAsk
	Block Decision = config.DecisionBlock
)

// Engine evaluates calls against a project's policy.
type Engine struct{ p config.Policy }

func New(p config.Policy) *Engine { return &Engine{p: p} }

// Decide returns the decision for tool of kind k called by agent. Rules are
// checked first (first match wins); otherwise the mode applies.
func (e *Engine) Decide(tool string, k Kind, agent string) Decision {
	for _, r := range e.p.Rules {
		if match(r.Tool, tool) && match(r.Agent, agent) {
			return Decision(r.Decision)
		}
	}
	if k == Admin {
		return Block
	}
	switch e.p.Mode {
	case config.ModeTrustReads:
		return Auto
	case config.ModeStrict:
		return Ask
	default: // writes_wait
		if k == Read {
			return Auto
		}
		return Ask
	}
}

func match(pattern, s string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	ok, err := path.Match(pattern, s)
	return err == nil && ok
}
