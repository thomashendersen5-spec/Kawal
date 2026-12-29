// Package rules mengimplementasikan mesin aturan deteksi bergaya Sigma (subset)
// untuk event Kawal: seleksi field dengan modifier contains/startswith/endswith/re/all
// dan kondisi boolean (and, or, not, tanda kurung).
package rules

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/thomashendersen5-spec/kawal/internal/model"
	"gopkg.in/yaml.v3"
)

//go:embed builtin/*.yaml
var builtinFS embed.FS

type fieldMatcher struct {
	field      string
	patterns   []string
	regexes    []*regexp.Regexp
	contains   bool
	startswith bool
	endswith   bool
	matchAll   bool
}

type selection struct {
	fields []*fieldMatcher
}

func (s *selection) eval(flat map[string]any) bool {
	if s == nil || len(s.fields) == 0 {
		return false
	}
	for _, f := range s.fields {
		if !f.eval(flat) {
			return false
		}
	}
	return true
}

func (m *fieldMatcher) eval(flat map[string]any) bool {
	v, ok := flat[m.field]
	if !ok || v == nil {
		return false
	}
	if list, ok := v.([]any); ok {
		for _, it := range list {
			if m.evalString(valueString(it)) {
				return true
			}
		}
		return false
	}
	return m.evalString(valueString(v))
}

func (m *fieldMatcher) evalString(s string) bool {
	if len(m.patterns) == 0 && len(m.regexes) == 0 {
		return false
	}
	if m.matchAll {
		for _, p := range m.patterns {
			if !m.matchPattern(s, p) {
				return false
			}
		}
		for _, re := range m.regexes {
			if !re.MatchString(s) {
				return false
			}
		}
		return true
	}
	for _, p := range m.patterns {
		if m.matchPattern(s, p) {
			return true
		}
	}
	for _, re := range m.regexes {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func (m *fieldMatcher) matchPattern(s, pat string) bool {
	ls := strings.ToLower(s)
	lp := strings.ToLower(pat)
	switch {
	case m.contains:
		return strings.Contains(ls, lp)
	case m.startswith:
		return strings.HasPrefix(ls, lp)
	case m.endswith:
		return strings.HasSuffix(ls, lp)
	default:
		return ls == lp
	}
}

// ---- Condition AST ----

type condNode interface {
	eval(sel map[string]*selection, flat map[string]any) bool
	collect(ids map[string]bool)
}

type identNode struct{ name string }

func (n *identNode) eval(sel map[string]*selection, flat map[string]any) bool {
	s, ok := sel[n.name]
	if !ok {
		return false
	}
	return s.eval(flat)
}
func (n *identNode) collect(ids map[string]bool) { ids[n.name] = true }

type notNode struct{ x condNode }

func (n *notNode) eval(sel map[string]*selection, flat map[string]any) bool {
	return !n.x.eval(sel, flat)
}
func (n *notNode) collect(ids map[string]bool) { n.x.collect(ids) }

type andNode struct{ a, b condNode }

func (n *andNode) eval(sel map[string]*selection, flat map[string]any) bool {
	return n.a.eval(sel, flat) && n.b.eval(sel, flat)
}
func (n *andNode) collect(ids map[string]bool) { n.a.collect(ids); n.b.collect(ids) }

type orNode struct{ a, b condNode }

func (n *orNode) eval(sel map[string]*selection, flat map[string]any) bool {
	return n.a.eval(sel, flat) || n.b.eval(sel, flat)
}
func (n *orNode) collect(ids map[string]bool) { n.a.collect(ids); n.b.collect(ids) }

type condParser struct {
	toks []string
	pos  int
}

func (p *condParser) peek() string {
	if p.pos >= len(p.toks) {
		return ""
	}
	return p.toks[p.pos]
}
func (p *condParser) next() string {
	t := p.peek()
	p.pos++
	return t
}

func (p *condParser) parseOr() (condNode, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "or") {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &orNode{left, right}
	}
	return left, nil
}

func (p *condParser) parseAnd() (condNode, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for strings.EqualFold(p.peek(), "and") {
		p.next()
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = &andNode{left, right}
	}
	return left, nil
}

func (p *condParser) parseNot() (condNode, error) {
	if strings.EqualFold(p.peek(), "not") {
		p.next()
		n, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return &notNode{n}, nil
	}
	return p.parsePrimary()
}

func (p *condParser) parsePrimary() (condNode, error) {
	t := p.next()
	switch {
	case t == "":
		return nil, fmt.Errorf("kondisi tidak lengkap")
	case t == "(":
		n, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, fmt.Errorf("tanda ')' tidak ditemukan")
		}
		return n, nil
	case t == ")":
		return nil, fmt.Errorf("tanda ')' berlebih")
	case strings.EqualFold(t, "and") || strings.EqualFold(t, "or"):
		return nil, fmt.Errorf("operator %q tidak diduga", t)
	default:
		return &identNode{name: t}, nil
	}
}

func tokenizeCondition(s string) []string {
	var toks []string
	i := 0
	for i < len(s) {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		if c == '(' || c == ')' {
			toks = append(toks, string(c))
			i++
			continue
		}
		j := i
		for j < len(s) {
			cj := s[j]
			if cj == ' ' || cj == '\t' || cj == '\n' || cj == '\r' || cj == '(' || cj == ')' {
				break
			}
			j++
		}
		toks = append(toks, s[i:j])
		i = j
	}
	return toks
}

// ---- Rule ----

type Compiled struct {
	meta       model.Rule
	selections map[string]*selection
	cond       condNode
}

func (c *Compiled) matches(flat map[string]any) bool {
	return c.cond.eval(c.selections, flat)
}

// Match adalah hasil pencocokan satu aturan terhadap satu event.
type Match struct {
	Rule *Compiled
	Meta model.Rule
}

func parseRule(data []byte, builtin bool) (*Compiled, error) {
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("YAML tidak valid: %w", err)
	}
	str := func(k string) string {
		if v, ok := raw[k]; ok && v != nil {
			return strings.TrimSpace(fmt.Sprint(v))
		}
		return ""
	}
	id := str("id")
	title := str("title")
	if id == "" || title == "" {
		return nil, fmt.Errorf("rule harus memiliki id dan title")
	}
	sev := strings.ToLower(str("severity"))
	switch sev {
	case "low", "medium", "high", "critical":
	case "":
		sev = "medium"
	default:
		return nil, fmt.Errorf("severity %q tidak dikenal", sev)
	}
	meta := model.Rule{
		ID:          id,
		Title:       title,
		Description: str("description"),
		Severity:    sev,
		Mitre:       str("mitre"),
		Tactic:      str("tactic"),
		Builtin:     builtin,
	}
	if tags, ok := raw["tags"].([]any); ok {
		for _, t := range tags {
			meta.Tags = append(meta.Tags, fmt.Sprint(t))
		}
	} else if ts, ok := raw["tags"].([]string); ok {
		meta.Tags = append(meta.Tags, ts...)
	}
	if ls, ok := raw["logsource"].(map[string]any); ok {
		if et, ok := ls["event_type"]; ok && et != nil {
			meta.EventType = strings.ToLower(strings.TrimSpace(fmt.Sprint(et)))
		}
	}
	det, ok := raw["detection"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("rule %s: blok detection tidak ditemukan", id)
	}
	condStr := ""
	if v, ok := det["condition"]; ok {
		condStr = strings.TrimSpace(fmt.Sprint(v))
	}
	if condStr == "" {
		return nil, fmt.Errorf("rule %s: condition wajib diisi", id)
	}
	meta.Condition = condStr

	sels := map[string]*selection{}
	for k, v := range det {
		if k == "condition" {
			continue
		}
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("rule %s: seleksi %q harus berupa map field", id, k)
		}
		s, err := compileSelection(m)
		if err != nil {
			return nil, fmt.Errorf("rule %s: seleksi %q: %w", id, k, err)
		}
		sels[k] = s
	}
	if len(sels) == 0 {
		return nil, fmt.Errorf("rule %s: tidak ada seleksi", id)
	}

	p := &condParser{toks: tokenizeCondition(condStr)}
	cond, err := p.parseOr()
	if err != nil {
		return nil, fmt.Errorf("rule %s: kondisi %q: %w", id, condStr, err)
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("rule %s: token berlebih pada kondisi: %q", id, p.toks[p.pos])
	}
	ids := map[string]bool{}
	cond.collect(ids)
	for name := range ids {
		if _, ok := sels[name]; !ok {
			return nil, fmt.Errorf("rule %s: seleksi %q pada condition tidak didefinisikan", id, name)
		}
	}
	return &Compiled{meta: meta, selections: sels, cond: cond}, nil
}

func compileSelection(m map[string]any) (*selection, error) {
	s := &selection{}
	for fieldSpec, val := range m {
		parts := strings.Split(fieldSpec, "|")
		fm := &fieldMatcher{field: strings.ToLower(strings.TrimSpace(parts[0]))}
		isRegex := false
		for _, mod := range parts[1:] {
			switch strings.ToLower(strings.TrimSpace(mod)) {
			case "contains":
				fm.contains = true
			case "startswith":
				fm.startswith = true
			case "endswith":
				fm.endswith = true
			case "re":
				isRegex = true
			case "all":
				fm.matchAll = true
			case "any":
				// default: OR antar pola
			default:
				return nil, fmt.Errorf("modifier %q tidak didukung", mod)
			}
		}
		vals := toList(val)
		if len(vals) == 0 {
			return nil, fmt.Errorf("field %q tidak memiliki nilai", fieldSpec)
		}
		for _, v := range vals {
			pat := valueString(v)
			if isRegex {
				re, err := regexp.Compile("(?i)" + pat)
				if err != nil {
					return nil, fmt.Errorf("regex %q tidak valid: %w", pat, err)
				}
				fm.regexes = append(fm.regexes, re)
			} else {
				fm.patterns = append(fm.patterns, pat)
			}
		}
		s.fields = append(s.fields, fm)
	}
	return s, nil
}

func toList(v any) []any {
	switch t := v.(type) {
	case nil:
		return nil
	case []any:
		return t
	case []string:
		out := make([]any, len(t))
		for i, s := range t {
			out[i] = s
		}
		return out
	default:
		return []any{t}
	}
}

func valueString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case int32:
		return strconv.FormatInt(int64(x), 10)
	case uint:
		return strconv.FormatUint(uint64(x), 10)
	case uint32:
		return strconv.FormatUint(uint64(x), 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case float32:
		return valueString(float64(x))
	case json.Number:
		return x.String()
	case nil:
		return ""
	default:
		return fmt.Sprint(x)
	}
}

// Flatten mengubah event menjadi map field datar (dot-notation) untuk pencocokan aturan.
func Flatten(ev *model.Event) map[string]any {
	m := map[string]any{
		"event.type":      strings.ToLower(ev.Type),
		"event.source":    strings.ToLower(ev.Source),
		"event.host":      ev.Host,
		"event.summary":   ev.Summary,
		"event.simulated": ev.Simulated,
		"host":            ev.Host,
		"summary":         ev.Summary,
		"simulated":       ev.Simulated,
		"pid":             ev.PID,
		"ppid":            ev.PPID,
	}
	flattenInto(m, "", ev.Data)
	return m
}

func flattenInto(dst map[string]any, prefix string, v any) {
	switch t := v.(type) {
	case map[string]any:
		for k, vv := range t {
			key := strings.ToLower(k)
			if prefix != "" {
				key = prefix + "." + key
			}
			if _, nested := vv.(map[string]any); nested {
				flattenInto(dst, key, vv)
			} else {
				dst[key] = vv
			}
		}
	case map[string]string:
		for k, vv := range t {
			key := strings.ToLower(k)
			if prefix != "" {
				key = prefix + "." + key
			}
			dst[key] = vv
		}
	}
}

// ---- Engine ----

type Engine struct {
	mu       sync.RWMutex
	rules    []*Compiled
	extraDir string
}

func New() *Engine {
	return &Engine{}
}

// Reload memuat ulang seluruh aturan bawaan + aturan YAML dari extraDir (bila ada).
// Aturan eksternal dengan id yang sama akan menimpa aturan bawaan.
func (e *Engine) Reload(extraDir string) (int, error) {
	byID := map[string]int{}
	var list []*Compiled

	entries, err := fs.ReadDir(builtinFS, "builtin")
	if err != nil {
		return 0, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || (!strings.HasSuffix(strings.ToLower(name), ".yaml") && !strings.HasSuffix(strings.ToLower(name), ".yml")) {
			continue
		}
		data, err := fs.ReadFile(builtinFS, "builtin/"+name)
		if err != nil {
			return 0, err
		}
		c, err := parseRule(data, true)
		if err != nil {
			return 0, fmt.Errorf("aturan bawaan %s: %w", name, err)
		}
		if _, dup := byID[c.meta.ID]; dup {
			return 0, fmt.Errorf("id aturan ganda: %s", c.meta.ID)
		}
		byID[c.meta.ID] = len(list)
		list = append(list, c)
	}

	if extraDir != "" {
		if st, err := os.Stat(extraDir); err == nil && st.IsDir() {
			files, _ := os.ReadDir(extraDir)
			sort.Slice(files, func(i, j int) bool { return files[i].Name() < files[j].Name() })
			for _, f := range files {
				name := f.Name()
				if f.IsDir() || (!strings.HasSuffix(strings.ToLower(name), ".yaml") && !strings.HasSuffix(strings.ToLower(name), ".yml")) {
					continue
				}
				data, err := os.ReadFile(filepath.Join(extraDir, name))
				if err != nil {
					return 0, fmt.Errorf("aturan %s: %w", name, err)
				}
				c, err := parseRule(data, false)
				if err != nil {
					return 0, fmt.Errorf("aturan %s: %w", name, err)
				}
				if idx, dup := byID[c.meta.ID]; dup {
					list[idx] = c
				} else {
					byID[c.meta.ID] = len(list)
					list = append(list, c)
				}
			}
		}
	}

	e.mu.Lock()
	e.rules = list
	e.extraDir = extraDir
	e.mu.Unlock()
	return len(list), nil
}

// Match mengembalikan semua aturan yang cocok dengan event.
func (e *Engine) Match(ev *model.Event) []Match {
	flat := Flatten(ev)
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []Match
	et := strings.ToLower(ev.Type)
	for _, r := range e.rules {
		if r.meta.EventType != "" && r.meta.EventType != et {
			continue
		}
		if r.matches(flat) {
			out = append(out, Match{Rule: r, Meta: r.meta})
		}
	}
	return out
}

// List mengembalikan metadata semua aturan yang termuat.
func (e *Engine) List() []model.Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]model.Rule, 0, len(e.rules))
	for _, r := range e.rules {
		out = append(out, r.meta)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return severityRank(out[i].Severity) > severityRank(out[j].Severity)
	})
	return out
}

func (e *Engine) Count() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.rules)
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
