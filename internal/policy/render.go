package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/cedar-policy/cedar-go"
	"go.yaml.in/yaml/v3"
)

func (d Duration) MarshalYAML() (any, error) {
	s := d.D().String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s, nil
}

// ToYAML writes a document the way a person would: no empty fields and no
// values that only repeat a default. Comments outside the Cedar rules are not
// part of a signed policy, so they can't be shown.
func ToYAML(d *Doc) ([]byte, error) {
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	c := &Doc{}
	if err := json.Unmarshal(b, c); err != nil {
		return nil, err
	}
	for _, r := range c.Resources {
		if r.Port == defaultPorts[r.Type] {
			r.Port = 0
		}
		if r.Approval.Count == 1 {
			r.Approval.Count = 0
		}
		if r.Approval.MaxWindow.D() == time.Hour {
			r.Approval.MaxWindow = 0
		}
		if r.Limits.MaxSession.D() == 8*time.Hour {
			r.Limits.MaxSession = 0
		}
	}
	var n yaml.Node
	if err := n.Encode(c); err != nil {
		return nil, err
	}
	prune(&n)
	var o bytes.Buffer
	e := yaml.NewEncoder(&o)
	e.SetIndent(2)
	if err := e.Encode(&n); err != nil {
		return nil, err
	}
	return o.Bytes(), e.Close()
}

// prune drops empty values and reports whether n itself is empty.
func prune(n *yaml.Node) bool {
	switch n.Kind {
	case yaml.MappingNode:
		var keep []*yaml.Node
		for i := 0; i+1 < len(n.Content); i += 2 {
			if !prune(n.Content[i+1]) {
				keep = append(keep, n.Content[i], n.Content[i+1])
			}
		}
		n.Content = keep
		return len(keep) == 0
	case yaml.SequenceNode:
		plain := true
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				prune(c)
				plain = false
			}
		}
		if plain {
			n.Style = yaml.FlowStyle
		}
		return len(n.Content) == 0
	case yaml.ScalarNode:
		return n.Tag == "!!null" || n.Value == "" || (n.Tag == "!!int" && n.Value == "0") || (n.Tag == "!!bool" && n.Value == "false") || n.Value == "0s"
	}
	return false
}

// NamesObjects tells whether a rule looks at the names of objects in a cluster.
func (d *Doc) NamesObjects() bool {
	return strings.Contains(d.Cedar, ".object") || strings.Contains(d.Cedar, `"object"`)
}

// Rule is one Cedar statement and where it stands in the text.
type Rule struct {
	ID     string          `json:"id"`
	Effect string          `json:"effect"`
	Start  int             `json:"start"` // byte offsets, comments before the rule included
	End    int             `json:"end"`
	Text   string          `json:"text"`
	AST    json.RawMessage `json:"ast"`
}

// Rules splits Cedar text into its statements.
func Rules(text string) ([]Rule, error) {
	var out []Rule
	start := 0
	for i := 0; i < len(text); i++ {
		switch {
		case text[i] == '"':
			for i++; i < len(text) && text[i] != '"'; i++ {
				if text[i] == '\\' {
					i++
				}
			}
		case strings.HasPrefix(text[i:], "//"):
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case text[i] == ';':
			r := Rule{Start: start, End: i + 1, Text: strings.TrimSpace(text[start : i+1])}
			var p cedar.Policy
			if err := p.UnmarshalCedar([]byte(r.Text)); err != nil {
				return nil, fmt.Errorf("rule %d: %w", len(out)+1, err)
			}
			r.ID, r.Effect = fmt.Sprintf("policy%d", len(out)), "forbid"
			if a, ok := p.Annotations()["id"]; ok {
				r.ID = string(a)
			}
			if p.Effect() == cedar.Permit {
				r.Effect = "permit"
			}
			var err error
			if r.AST, err = p.MarshalJSON(); err != nil {
				return nil, err
			}
			out = append(out, r)
			start = i + 1
		}
	}
	for _, l := range strings.Split(text[start:], "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "//") {
			return nil, fmt.Errorf("rule %d does not end with a semicolon", len(out)+1)
		}
	}
	return out, nil
}
