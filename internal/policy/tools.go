package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
)

var toolDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// CleanTool re-encodes the definition of an MCP tool, the whole object as its
// server sends it, and returns its name and digest. The order of keys doesn't
// count. Everything else does, also what no person would see, because a model
// may read it.
func CleanTool(raw []byte) (name string, def json.RawMessage, digest string, err error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var m map[string]any
	if err = d.Decode(&m); err != nil {
		return
	}
	if name, _ = m["name"].(string); !validTool(name) {
		return name, nil, "", errors.New("a tool has no name, or one that can't be used")
	}
	def, err = json.Marshal(m)
	return name, def, "sha256:" + Digest(string(def)), err
}

func validTool(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}

func (r *Resource) checkTools() error {
	if r.Type != "mcp" {
		return errors.New("tools can be listed for type mcp only")
	}
	if len(r.Tools) == 0 {
		return errors.New("the list of accepted tools is empty. Leave tools out to allow every tool that the rules allow")
	}
	if u, err := url.Parse(r.Upstream); err != nil || u.Path == "" {
		return errors.New("accepted tools need the whole address of the MCP server in upstream, such as https://tools.example.internal/mcp")
	}
	for name, d := range r.Tools {
		if !validTool(name) || !toolDigest.MatchString(d) {
			return fmt.Errorf("tool %q needs the digest that lockdown tools shows", name)
		}
	}
	return nil
}
