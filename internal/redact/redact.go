package redact

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"sync"
)

// Rule defines a sensitive-data pattern and its deterministic replacement tag.
type Rule struct {
	Name        string
	Tag         string
	Regex       *regexp.Regexp
	Replacement string
	PathOnly    bool
}

// Finding describes a potential unredacted secret discovered during an audit scan.
type Finding struct {
	Rule   string `json:"rule"`
	Tag    string `json:"tag"`
	Count  int    `json:"count"`
	Sample string `json:"sample,omitempty"`
}

// Engine performs deterministic secret redaction and non-mutating scanning.
type Engine struct {
	rules []Rule
	mu    sync.Mutex
	hits  map[string]int
}

var defaultRules = []Rule{
	{
		Name:        "PEM_PRIVATE_KEY",
		Tag:         "<REDACTED:PEM_PRIVATE_KEY>",
		Regex:       regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		Replacement: "<REDACTED:PEM_PRIVATE_KEY>",
	},
	{
		Name:        "ANTHROPIC_KEY",
		Tag:         "<REDACTED:ANTHROPIC_KEY>",
		Regex:       regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`),
		Replacement: "<REDACTED:ANTHROPIC_KEY>",
	},
	{
		Name:        "OPENAI_KEY",
		Tag:         "<REDACTED:OPENAI_KEY>",
		Regex:       regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`),
		Replacement: "<REDACTED:OPENAI_KEY>",
	},
	{
		Name:        "GITHUB_TOKEN",
		Tag:         "<REDACTED:GITHUB_TOKEN>",
		Regex:       regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
		Replacement: "<REDACTED:GITHUB_TOKEN>",
	},
	{
		Name:        "AWS_ACCESS_KEY",
		Tag:         "<REDACTED:AWS_ACCESS_KEY>",
		Regex:       regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
		Replacement: "<REDACTED:AWS_ACCESS_KEY>",
	},
	{
		Name:        "GOOGLE_API_KEY",
		Tag:         "<REDACTED:GOOGLE_API_KEY>",
		Regex:       regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}\b`),
		Replacement: "<REDACTED:GOOGLE_API_KEY>",
	},
	{
		Name:        "JWT",
		Tag:         "<REDACTED:JWT>",
		Regex:       regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`),
		Replacement: "<REDACTED:JWT>",
	},
	{
		Name:        "BEARER_TOKEN",
		Tag:         "<REDACTED:BEARER_TOKEN>",
		Regex:       regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}`),
		Replacement: "Bearer <REDACTED:BEARER_TOKEN>",
	},
	{
		Name:        "DB_CONN",
		Tag:         "<REDACTED:DB_CONN>",
		Regex:       regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|mssql)://[^\s"'<>]+`),
		Replacement: "<REDACTED:DB_CONN>",
	},
	{
		Name:        "LOCAL_PATH",
		Tag:         "<REDACTED:LOCAL_PATH>",
		Regex:       regexp.MustCompile(`(?:[A-Za-z]:\\Users\\[^\\/"'\s<>]+(?:\\[^\\/"'\s<>]+)*|/(?:Users|home)/[^/"'\s<>]+(?:/[^/"'\s<>]+)*)`),
		Replacement: "<REDACTED:LOCAL_PATH>",
		PathOnly:    true,
	},
}

// NewEngine creates a redaction Engine. Local user absolute paths are redacted only when includePaths is true.
func NewEngine(includePaths bool) *Engine {
	rules := make([]Rule, 0, len(defaultRules))
	for _, r := range defaultRules {
		if r.PathOnly && !includePaths {
			continue
		}
		rules = append(rules, r)
	}
	return &Engine{
		rules: rules,
		hits:  make(map[string]int),
	}
}

// RedactString applies all enabled rules to s and returns the redacted string and matched rule names.
func (e *Engine) RedactString(s string) (string, []string) {
	if s == "" {
		return s, nil
	}
	var matched []string
	seen := make(map[string]bool)
	out := s
	for _, r := range e.rules {
		count := 0
		out = r.Regex.ReplaceAllStringFunc(out, func(m string) string {
			count++
			return r.Replacement
		})
		if count > 0 {
			if !seen[r.Name] {
				seen[r.Name] = true
				matched = append(matched, r.Name)
			}
			e.mu.Lock()
			e.hits[r.Name] += count
			e.mu.Unlock()
		}
	}
	return out, matched
}

// RedactJSON recursively redacts string values inside a JSON payload while preserving valid JSON structure
// and 64-bit integer precision.
func (e *Engine) RedactJSON(raw json.RawMessage) (json.RawMessage, bool, []string) {
	if len(raw) == 0 {
		return raw, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		// Fall back to plain-string redaction if payload is not valid JSON.
		out, rules := e.RedactString(string(raw))
		if len(rules) == 0 {
			return raw, false, nil
		}
		return json.RawMessage(out), true, rules
	}
	matchedSet := make(map[string]bool)
	redactedVal := e.walkJSON(v, matchedSet)
	if len(matchedSet) == 0 {
		return raw, false, nil
	}
	b, err := marshalNoEscape(redactedVal)
	if err != nil {
		return raw, false, nil
	}
	rules := make([]string, 0, len(matchedSet))
	for k := range matchedSet {
		rules = append(rules, k)
	}
	sort.Strings(rules)
	return b, true, rules
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

func (e *Engine) walkJSON(v any, matchedSet map[string]bool) any {
	switch val := v.(type) {
	case string:
		out, rules := e.RedactString(val)
		for _, r := range rules {
			matchedSet[r] = true
		}
		return out
	case []any:
		res := make([]any, len(val))
		for i, item := range val {
			res[i] = e.walkJSON(item, matchedSet)
		}
		return res
	case map[string]any:
		res := make(map[string]any, len(val))
		for k, item := range val {
			res[k] = e.walkJSON(item, matchedSet)
		}
		return res
	default:
		return v
	}
}

// Stats returns a snapshot of cumulative rule hit counts.
func (e *Engine) Stats() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string]int, len(e.hits))
	for k, v := range e.hits {
		out[k] = v
	}
	return out
}

// TotalHits returns the total number of redactions performed so far.
func (e *Engine) TotalHits() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	total := 0
	for _, v := range e.hits {
		total += v
	}
	return total
}

// Scan inspects text for potential unredacted secrets without mutating it.
func (e *Engine) Scan(text string) []Finding {
	if text == "" {
		return nil
	}
	var findings []Finding
	for _, r := range e.rules {
		matches := r.Regex.FindAllString(text, -1)
		if len(matches) == 0 {
			continue
		}
		sample := matches[0]
		if len(sample) > 12 {
			sample = sample[:6] + "..." + sample[len(sample)-4:]
		}
		findings = append(findings, Finding{
			Rule:   r.Name,
			Tag:    r.Tag,
			Count:  len(matches),
			Sample: sample,
		})
	}
	return findings
}

// ScanJSON recursively scans string values inside raw JSON for unredacted secrets.
func (e *Engine) ScanJSON(raw json.RawMessage) []Finding {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return e.Scan(string(raw))
	}
	counts := make(map[string]*Finding)
	e.scanWalk(v, counts)
	if len(counts) == 0 {
		return nil
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	res := make([]Finding, 0, len(keys))
	for _, k := range keys {
		res = append(res, *counts[k])
	}
	return res
}

func (e *Engine) scanWalk(v any, counts map[string]*Finding) {
	switch val := v.(type) {
	case string:
		for _, f := range e.Scan(val) {
			if existing, ok := counts[f.Rule]; ok {
				existing.Count += f.Count
			} else {
				cp := f
				counts[f.Rule] = &cp
			}
		}
	case []any:
		for _, item := range val {
			e.scanWalk(item, counts)
		}
	case map[string]any:
		for _, item := range val {
			e.scanWalk(item, counts)
		}
	}
}
