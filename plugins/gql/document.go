package gql

import (
	"errors"
	"fmt"
)

// Operation is one executable definition in a GraphQL document.
type Operation struct {
	Type string // query | mutation | subscription
	Name string // empty for anonymous operations
}

// Operations lists the operations in doc without a full GraphQL parser.
//
// It only needs to answer one question reliably: which operation type will
// the server execute? Strings, block strings, comments, directives and
// variable default values are skipped so words like "mutation" inside them
// are never mistaken for an operation.
func Operations(doc string) ([]Operation, error) {
	var (
		ops        []Operation
		pending    *Operation
		named      bool
		inFragment bool
		braces     int
		parens     int
		skipName   bool
	)
	r := []rune(doc)
	for i := 0; i < len(r); i++ {
		c := r[i]
		switch {
		case c == '#':
			for i < len(r) && r[i] != '\n' {
				i++
			}
		case c == '"':
			if i+2 < len(r) && r[i+1] == '"' && r[i+2] == '"' {
				i += 3
				for ; i < len(r); i++ {
					if r[i] == '\\' && i+3 < len(r) && r[i+1] == '"' && r[i+2] == '"' && r[i+3] == '"' {
						i += 3
						continue
					}
					if r[i] == '"' && i+2 < len(r) && r[i+1] == '"' && r[i+2] == '"' {
						i += 2
						break
					}
				}
				if i >= len(r) {
					return nil, errors.New("unterminated block string")
				}
				continue
			}
			i++
			for ; i < len(r) && r[i] != '"'; i++ {
				if r[i] == '\\' {
					i++
				}
				if i < len(r) && r[i] == '\n' {
					return nil, errors.New("unterminated string")
				}
			}
			if i >= len(r) {
				return nil, errors.New("unterminated string")
			}
		case c == '{':
			if braces == 0 && parens == 0 {
				switch {
				case pending != nil:
					ops = append(ops, *pending)
					pending = nil
				case inFragment:
					inFragment = false
				default:
					ops = append(ops, Operation{Type: "query"}) // shorthand { ... }
				}
			}
			braces++
		case c == '}':
			braces--
			if braces < 0 {
				return nil, errors.New("unbalanced braces")
			}
		case c == '(':
			parens++
		case c == ')':
			parens--
		case c == '@':
			skipName = true
		case isNameStart(c):
			j := i
			for j < len(r) && isNameChar(r[j]) {
				j++
			}
			word := string(r[i:j])
			i = j - 1
			if braces != 0 || parens != 0 {
				continue
			}
			if skipName {
				skipName = false
				continue
			}
			switch {
			case pending == nil && !inFragment && (word == "query" || word == "mutation" || word == "subscription"):
				pending, named = &Operation{Type: word}, false
			case pending == nil && !inFragment && word == "fragment":
				inFragment = true
			case pending != nil && !named:
				pending.Name, named = word, true
			}
		}
	}
	if braces != 0 || parens != 0 || pending != nil {
		return nil, errors.New("document is incomplete (unbalanced braces or an operation without a selection set)")
	}
	if len(ops) == 0 {
		return nil, errors.New("document has no operation")
	}
	return ops, nil
}

// Selected returns the operation the server will execute for operationName.
func Selected(doc, operationName string) (Operation, error) {
	ops, err := Operations(doc)
	if err != nil {
		return Operation{}, fmt.Errorf("could not read the GraphQL document: %w", err)
	}
	if operationName == "" {
		if len(ops) != 1 {
			return Operation{}, fmt.Errorf("the document has %d operations; set operationName", len(ops))
		}
		return ops[0], nil
	}
	for _, op := range ops {
		if op.Name == operationName {
			return op, nil
		}
	}
	return Operation{}, fmt.Errorf("no operation named %q in the document", operationName)
}

func isNameStart(c rune) bool { return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') }
func isNameChar(c rune) bool  { return isNameStart(c) || (c >= '0' && c <= '9') }
