package secretredact

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/sebastian93921/artifex/toolpolicy"
)

const Placeholder = "[redacted]"

type replacement struct {
	old string
	new string
}

var (
	mu           sync.RWMutex
	registered   = map[string]struct{}{}
	patterns     = []replacement{}
	patternIndex = map[string]struct{}{}
)

func Register(vals ...string) {
	mu.Lock()
	defer mu.Unlock()
	added := false
	for _, v := range vals {
		if v == "" {
			continue
		}
		if _, ok := registered[v]; ok {
			continue
		}
		registered[v] = struct{}{}
		added = true
		addValueLocked(v)
	}
	if added {
		sort.Slice(patterns, func(i, j int) bool {
			if len(patterns[i].old) != len(patterns[j].old) {
				return len(patterns[i].old) > len(patterns[j].old)
			}
			return patterns[i].old < patterns[j].old
		})
	}
}

func addPatternLocked(old, new string) {
	if old == "" || old == new {
		return
	}
	if _, ok := patternIndex[old]; ok {
		return
	}
	patternIndex[old] = struct{}{}
	patterns = append(patterns, replacement{old: old, new: new})
}

func addValueLocked(v string) {
	quoted := jsonString(v)
	addPatternLocked(quoted, jsonString(Placeholder))
	inner := quoted[1 : len(quoted)-1]
	if inner != "" {
		addPatternLocked(`\"`+inner+`\"`, `\"`+Placeholder+`\"`)
	}
	if len(v) < 4 {
		return
	}
	addPatternLocked(v, Placeholder)
	if inner != v {
		addPatternLocked(inner, Placeholder)
	}
	for _, enc := range []string{
		url.QueryEscape(v),
		url.PathEscape(v),
		base64.StdEncoding.EncodeToString([]byte(v)),
		base64.RawStdEncoding.EncodeToString([]byte(v)),
		base64.URLEncoding.EncodeToString([]byte(v)),
		base64.RawURLEncoding.EncodeToString([]byte(v)),
	} {
		if enc != "" && enc != v {
			addPatternLocked(enc, Placeholder)
		}
	}
}

func jsonString(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `"` + s + `"`
	}
	return string(b)
}

func HasSecrets() bool {
	mu.RLock()
	defer mu.RUnlock()
	return len(patterns) > 0
}

func ScrubString(s string) string {
	if s == "" {
		return s
	}
	mu.RLock()
	if len(patterns) == 0 {
		mu.RUnlock()
		return s
	}
	ps := patterns
	mu.RUnlock()
	for _, p := range ps {
		if strings.Contains(s, p.old) {
			s = strings.ReplaceAll(s, p.old, p.new)
		}
	}
	return s
}

func ScrubBytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}
	s := ScrubString(string(b))
	if s == string(b) {
		return b
	}
	return []byte(s)
}

func ScrubJSON(raw []byte) []byte {
	if len(raw) == 0 {
		return raw
	}
	changed, out := scrubJSONValue(raw)
	if changed {
		if b, err := json.Marshal(out); err == nil {
			raw = b
		}
	}
	return ScrubBytes(raw)
}

func scrubJSONValue(raw []byte) (bool, any) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return false, nil
	}
	changed := scrubValue(v)
	return changed, v
}

func scrubValue(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		changed := false
		for k, val := range x {
			if toolpolicy.SensitiveParam(k) {
				if val != nil {
					x[k] = Placeholder
					changed = true
				}
				continue
			}
			if scrubValue(val) {
				changed = true
			}
		}
		return changed
	case []any:
		changed := false
		for _, item := range x {
			if scrubValue(item) {
				changed = true
			}
		}
		return changed
	default:
		return false
	}
}

func ScrubJSONRaw(raw json.RawMessage) json.RawMessage {
	return json.RawMessage(ScrubJSON([]byte(raw)))
}

func ResetForTests() {
	mu.Lock()
	defer mu.Unlock()
	registered = map[string]struct{}{}
	patterns = nil
	patternIndex = map[string]struct{}{}
}

func RegisteredValues() []string {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]string, 0, len(registered))
	for v := range registered {
		out = append(out, v)
	}
	return out
}
