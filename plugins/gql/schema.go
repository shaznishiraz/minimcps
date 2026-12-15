package gql

import (
	"fmt"
	"sort"
	"strings"
)

const introspectionQuery = `query MiniMCPsIntrospection {
  __schema {
    queryType { name } mutationType { name } subscriptionType { name }
    types {
      kind name description
      fields(includeDeprecated: true) { name description args { name description type { ...T } defaultValue } type { ...T } isDeprecated deprecationReason }
      inputFields { name description type { ...T } defaultValue }
      interfaces { ...T }
      enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason }
      possibleTypes { ...T }
    }
  }
}
fragment T on __Type { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } } } }`

// Schema is the introspection result.
type Schema struct {
	QueryType        *Named     `json:"queryType"`
	MutationType     *Named     `json:"mutationType"`
	SubscriptionType *Named     `json:"subscriptionType"`
	Types            []FullType `json:"types"`

	byName map[string]*FullType
}

type Named struct {
	Name string `json:"name"`
}

type FullType struct {
	Kind          string       `json:"kind"`
	Name          string       `json:"name"`
	Description   string       `json:"description"`
	Fields        []Field      `json:"fields"`
	InputFields   []InputValue `json:"inputFields"`
	Interfaces    []TypeRef    `json:"interfaces"`
	EnumValues    []EnumValue  `json:"enumValues"`
	PossibleTypes []TypeRef    `json:"possibleTypes"`
}

type Field struct {
	Name              string       `json:"name"`
	Description       string       `json:"description"`
	Args              []InputValue `json:"args"`
	Type              TypeRef      `json:"type"`
	IsDeprecated      bool         `json:"isDeprecated"`
	DeprecationReason string       `json:"deprecationReason"`
}

type InputValue struct {
	Name         string  `json:"name"`
	Description  string  `json:"description"`
	Type         TypeRef `json:"type"`
	DefaultValue *string `json:"defaultValue"`
}

type EnumValue struct {
	Name              string `json:"name"`
	Description       string `json:"description"`
	IsDeprecated      bool   `json:"isDeprecated"`
	DeprecationReason string `json:"deprecationReason"`
}

type TypeRef struct {
	Kind   string   `json:"kind"`
	Name   *string  `json:"name"`
	OfType *TypeRef `json:"ofType"`
}

func (s *Schema) index() {
	s.byName = make(map[string]*FullType, len(s.Types))
	for i := range s.Types {
		s.byName[s.Types[i].Name] = &s.Types[i]
	}
}

// Type returns a named type or nil.
func (s *Schema) Type(name string) *FullType { return s.byName[name] }

// Root returns the query or mutation root type.
func (s *Schema) Root(kind string) *FullType {
	var n *Named
	switch kind {
	case "query":
		n = s.QueryType
	case "mutation":
		n = s.MutationType
	}
	if n == nil {
		return nil
	}
	return s.Type(n.Name)
}

// String renders a type reference as GraphQL SDL, e.g. [Order!]!.
func (t TypeRef) String() string {
	switch t.Kind {
	case "NON_NULL":
		if t.OfType != nil {
			return t.OfType.String() + "!"
		}
	case "LIST":
		if t.OfType != nil {
			return "[" + t.OfType.String() + "]"
		}
	}
	if t.Name != nil {
		return *t.Name
	}
	return "?"
}

// Named unwraps lists and non-nulls to the underlying named type.
func (t TypeRef) Named() string {
	for cur := &t; cur != nil; cur = cur.OfType {
		if cur.Name != nil {
			return *cur.Name
		}
	}
	return ""
}

// Required reports whether the outermost wrapper is NON_NULL.
func (t TypeRef) Required() bool { return t.Kind == "NON_NULL" }

func argList(args []InputValue) string {
	if len(args) == 0 {
		return ""
	}
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = a.Name + ": " + a.Type.String()
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}

// suggest returns names that contain q (case-insensitive), for "did you mean".
func suggest(names []string, q string) []string {
	q = strings.ToLower(q)
	var out []string
	for _, n := range names {
		if strings.Contains(strings.ToLower(n), q) || strings.Contains(q, strings.ToLower(n)) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	if len(out) > 10 {
		out = out[:10]
	}
	return out
}

// --- request builder ---------------------------------------------------------

type builder struct {
	s        *Schema
	maxDepth int
}

// selection renders a selection set for typeName, or "" for leaf types.
func (b *builder) selection(typeName string, depth int, indent string) string {
	t := b.s.Type(typeName)
	if t == nil {
		return ""
	}
	switch t.Kind {
	case "SCALAR", "ENUM":
		return ""
	case "UNION":
		return " {\n" + indent + "  __typename\n" + indent + "}"
	}
	var lines []string
	for _, f := range t.Fields {
		if f.IsDeprecated || hasRequiredArgs(f.Args) || len(lines) >= 25 {
			continue
		}
		ft := b.s.Type(f.Type.Named())
		if ft == nil {
			continue
		}
		if ft.Kind == "SCALAR" || ft.Kind == "ENUM" {
			lines = append(lines, indent+"  "+f.Name)
			continue
		}
		if depth < b.maxDepth {
			if sub := b.selection(ft.Name, depth+1, indent+"  "); sub != "" {
				lines = append(lines, indent+"  "+f.Name+sub)
			}
		}
	}
	if len(lines) == 0 {
		lines = []string{indent + "  __typename"}
	}
	return " {\n" + strings.Join(lines, "\n") + "\n" + indent + "}"
}

func hasRequiredArgs(args []InputValue) bool {
	for _, a := range args {
		if a.Type.Required() && a.DefaultValue == nil {
			return true
		}
	}
	return false
}

// placeholder returns an example JSON value for a type.
func (b *builder) placeholder(t TypeRef, depth int) any {
	switch {
	case t.Kind == "NON_NULL" && t.OfType != nil:
		return b.placeholder(*t.OfType, depth)
	case t.Kind == "LIST" && t.OfType != nil:
		return []any{b.placeholder(*t.OfType, depth)}
	}
	name := t.Named()
	switch name {
	case "Int", "Long", "Short", "Byte":
		return 0
	case "Float", "Decimal":
		return 0.0
	case "Boolean":
		return false
	case "String", "ID", "UUID", "Uuid":
		return ""
	}
	ft := b.s.Type(name)
	if ft == nil {
		return nil
	}
	switch ft.Kind {
	case "ENUM":
		if len(ft.EnumValues) > 0 {
			return ft.EnumValues[0].Name
		}
	case "INPUT_OBJECT":
		obj := map[string]any{}
		if depth >= 4 {
			return obj
		}
		for _, f := range ft.InputFields {
			if f.Type.Required() && f.DefaultValue == nil {
				obj[f.Name] = b.placeholder(f.Type, depth+1)
			}
		}
		return obj
	}
	return fmt.Sprintf("<%s>", name)
}
