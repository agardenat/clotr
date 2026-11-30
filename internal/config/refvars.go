package config

import (
	"bytes"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	refVarRe   = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	refValueRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+(#[A-Za-z0-9_.-]+)?$`)
)

type RefVar struct {
	Owner   string
	Key     string
	Var     string
	Value   string
	Invalid bool
}

func expandRefVars(data []byte) ([]byte, []RefVar, error) {
	if !bytes.Contains(data, []byte("${")) {
		return data, nil, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return data, nil, nil
	}
	var found []RefVar
	changed := false
	walkRefVars(&doc, "", &found, &changed)
	if !changed {
		return data, found, nil
	}
	out, err := yaml.Marshal(&doc)
	if err != nil {
		return nil, nil, err
	}
	return out, found, nil
}

func walkRefVars(n *yaml.Node, owner string, found *[]RefVar, changed *bool) {
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			walkRefVars(c, owner, found, changed)
		}
	case yaml.MappingNode:
		if name := field(n, "name"); name != "" {
			owner = name
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if v.Kind == yaml.ScalarNode && strings.HasSuffix(k.Value, "_vault") && strings.Contains(v.Value, "${") {
				v.Value = expandRef(v.Value, owner, k.Value, found)
				*changed = true
				continue
			}
			walkRefVars(v, owner, found, changed)
		}
	}
}

func expandRef(ref, owner, key string, found *[]RefVar) string {
	empty := false
	out := refVarRe.ReplaceAllStringFunc(ref, func(m string) string {
		name := refVarRe.FindStringSubmatch(m)[1]
		v := strings.TrimSpace(os.Getenv(name))
		switch {
		case v == "":
			*found = append(*found, RefVar{Owner: owner, Key: key, Var: name})
			empty = true
		case !refValueRe.MatchString(v):
			*found = append(*found, RefVar{Owner: owner, Key: key, Var: name, Value: v, Invalid: true})
			empty = true
		}
		return v
	})
	if empty {
		return ""
	}
	return out
}

func (c *Config) RefVarsFor(in Instance) []RefVar {
	var out []RefVar
	for _, r := range c.RefVars {
		if r.Owner == "" || r.Owner == in.Name || r.Owner == in.Project || r.Owner == in.Client {
			out = append(out, r)
		}
	}
	return out
}
