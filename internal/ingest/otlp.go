package ingest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	cmn "go.opentelemetry.io/proto/otlp/common/v1"
	otlp "go.opentelemetry.io/proto/otlp/trace/v1"
)

// Tree is a span tree: a flat span slice plus an index of children keyed by
// ParentID. ForkSpan's m1 navigator renders this tree.
type Tree struct {
	Spans    []Span
	byID     map[string]*Span
	children map[string][]string // parentID -> child IDs in start order
}

// LoadFile reads an OTLP-JSON export from path and returns the span tree.
// The export must be a canonical OTLP TracesData envelope
// ({"resourceSpans": [...]}).
func LoadFile(path string) (*Tree, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read trace %q: %w", path, err)
	}
	return LoadBytes(data)
}

// LoadBytes parses an OTLP-JSON byte slice into a span tree. The OTLP/JSON
// wire format hex-encodes traceId/spanId and string-encodes the uint64
// unixNano timestamps (per the OTLP-JSON spec), so ForkSpan parses the
// envelope directly rather than via protojson (which would base64-decode the
// hex IDs).
func LoadBytes(data []byte) (*Tree, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty trace input")
	}
	trimmed := data
	for len(trimmed) > 0 && (trimmed[0] == ' ' || trimmed[0] == '\n' || trimmed[0] == '\r' || trimmed[0] == '\t') {
		trimmed = trimmed[1:]
	}
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty trace input")
	}

	var env otlpEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("parse OTLP-JSON: %w", err)
	}
	spans, err := convertEnvelope(env)
	if err != nil {
		return nil, fmt.Errorf("parse OTLP-JSON: %w", err)
	}
	seenIDs := make(map[string]bool, len(spans))
	for _, s := range spans {
		// spanId is the identity every surface is keyed on (-s queries, the
		// byID index, child edges) and "" is the model's "no parent" sentinel,
		// so a record without one is unaddressable. Report it instead of
		// ingesting a span that could only corrupt other spans' ancestry.
		if s.SpanID == "" {
			return nil, fmt.Errorf("span %q has an empty spanId (spanId is required by OTLP and is the id ForkSpan keys on)", s.Name)
		}
		// NewTree indexes byID last-write-wins, so two records sharing a
		// spanId would silently make the first one unreachable by id — lost
		// from --list and snapshots while the query still exits 0. Reject the
		// duplicate at the parse boundary, mirroring the empty-spanId guard.
		if seenIDs[s.SpanID] {
			return nil, fmt.Errorf("duplicate spanId %q (span %q): spanId must be unique within a trace", s.SpanID, s.Name)
		}
		seenIDs[s.SpanID] = true
	}
	return NewTree(spans), nil
}

// NewTree builds a span tree from a flat span slice, indexing by ID and
// grouping children by ParentID in start-time order. An empty SpanID is never
// indexed: "" means "no parent" (see Roots), so indexing it would make every
// root span's empty ParentID resolve to that unrelated span and fabricate an
// ancestry.
func NewTree(spans []Span) *Tree {
	t := &Tree{
		Spans:    spans,
		byID:     make(map[string]*Span, len(spans)),
		children: make(map[string][]string, len(spans)),
	}
	for i := range spans {
		if spans[i].SpanID != "" {
			t.byID[spans[i].SpanID] = &spans[i]
		}
	}
	ordered := make([]Span, len(spans))
	copy(ordered, spans)
	sort.SliceStable(ordered, func(i, j int) bool {
		return LessSpan(ordered[i], ordered[j])
	})
	for i := range ordered {
		if ordered[i].SpanID == "" {
			continue
		}
		pid := ordered[i].ParentID
		t.children[pid] = append(t.children[pid], ordered[i].SpanID)
	}
	return t
}

// LessSpan is the total order every ForkSpan surface sorts spans by: start
// time, then spanId. Ties on Start are broken by SpanID so ordering does not
// depend on the export's raw array order or on resourceSpans batching — the
// same span set renders and serializes identically however a collector
// serialized it. Exported because fork.Snapshot and diff.Subgraph re-sort the
// same spans.
func LessSpan(a, b Span) bool {
	if a.Start.Equal(b.Start) {
		return a.SpanID < b.SpanID
	}
	return a.Start.Before(b.Start)
}

// Get returns the span with id, or nil.
func (t *Tree) Get(id string) *Span { return t.byID[id] }

// Children returns the child span IDs of parentID in start order.
func (t *Tree) Children(parentID string) []string { return t.children[parentID] }

// Roots returns root span IDs: spans whose ParentID is empty OR whose parent is
// absent from the export (orphan spans — OTLP-spec-allowed for partial collector
// grabs) OR whose parent chain is trapped in a cycle (a malformed /
// compromised-agent trace: a self-loop or mutual loop). Cycle-bound spans can
// never be reached by walking down from a real root, so they surface as roots
// themselves — otherwise they would silently vanish from the navigator and
// `inspect --list` (exit 0, no output) while staying snapshot-able via -s.
func (t *Tree) Roots() []string {
	seen := map[string]bool{}
	var roots []string
	for _, s := range t.Spans {
		if (s.ParentID == "" || t.Get(s.ParentID) == nil || t.parentCycle(s.SpanID)) && !seen[s.SpanID] {
			roots = append(roots, s.SpanID)
			seen[s.SpanID] = true
		}
	}
	sort.SliceStable(roots, func(i, j int) bool {
		a, b := t.byID[roots[i]], t.byID[roots[j]]
		return LessSpan(*a, *b)
	})
	return roots
}

// parentCycle reports whether the parent chain from id's parent revisits a
// span before terminating — i.e. id is trapped in (or hangs off) a parent
// cycle and is unreachable from any real root. The walk is bounded by a
// seen-set, the same guard pattern as diff.Subgraph, fork.Snapshot and the TUI
// flattener, so a malformed chain can only cost one chain walk.
func (t *Tree) parentCycle(id string) bool {
	start := t.Get(id)
	if start == nil {
		return false
	}
	seen := map[string]bool{id: true}
	for cur := t.Get(start.ParentID); cur != nil; cur = t.Get(cur.ParentID) {
		if seen[cur.SpanID] {
			return true
		}
		seen[cur.SpanID] = true
	}
	return false
}

// ToolCalls returns every tool-call span (Role==Tool) in start order.
func (t *Tree) ToolCalls() []Span {
	var out []Span
	for _, s := range t.Spans {
		if s.IsToolCall() {
			out = append(out, s)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return LessSpan(out[i], out[j]) })
	return out
}

// IntrusionSpan returns the span marked forkspan.intrusion=true in the
// recorded trace, or "" if none is marked.
func (t *Tree) IntrusionSpan() string {
	for _, s := range t.Spans {
		if a, ok := s.Attr("forkspan.intrusion"); ok {
			if b, _ := a.Value.(bool); b {
				return s.SpanID
			}
		}
	}
	return ""
}

// ---- OTLP/JSON wire-format structs (hex IDs, string unixNano) ----

type otlpEnvelope struct {
	ResourceSpans []otlpResourceSpans `json:"resourceSpans"`
}

type otlpResourceSpans struct {
	Resource   *otlpResource    `json:"resource,omitempty"`
	ScopeSpans []otlpScopeSpans `json:"scopeSpans"`
}

type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes"`
}

type otlpScopeSpans struct {
	Scope *otlpScope     `json:"scope,omitempty"`
	Spans []otlpSpanJSON `json:"spans"`
}

type otlpScope struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type otlpSpanJSON struct {
	TraceID           string          `json:"traceId"`
	SpanID            string          `json:"spanId"`
	ParentSpanID      string          `json:"parentSpanId"`
	Name              string          `json:"name"`
	Kind              otlpString      `json:"kind"`
	StartTimeUnixNano otlpString      `json:"startTimeUnixNano"`
	EndTimeUnixNano   otlpString      `json:"endTimeUnixNano"`
	Attributes        []otlpKeyValue  `json:"attributes"`
	Status            *otlpStatusJSON `json:"status"`
}

type otlpStatusJSON struct {
	Code    otlpString `json:"code"`
	Message string     `json:"message"`
}

// otlpString accepts the two encodings the OTLP/JSON spec mandates for these
// scalar fields: enum fields ("kind", "status.code") "MUST be encoded as
// integer values", and 64-bit integer fields (startTimeUnixNano /
// endTimeUnixNano) are decoded accepting "either numbers or strings". The raw
// token text is kept — string content unquoted, number literal verbatim — so
// each use site (spanKindFromWire, statusCodeFromWire, parseNanoTime) can
// interpret both forms. Any other bare token (e.g. null) flows through and
// degrades to the zero value at the use site, matching protojson semantics.
type otlpString string

func (s *otlpString) UnmarshalJSON(b []byte) error {
	t := bytes.TrimSpace(b)
	if len(t) > 0 && t[0] == '"' {
		var v string
		if err := json.Unmarshal(t, &v); err != nil {
			return err
		}
		*s = otlpString(v)
		return nil
	}
	*s = otlpString(t)
	return nil
}

type otlpKeyValue struct {
	Key   string      `json:"key"`
	Value otlpAnyJSON `json:"value"`
}

// otlpAnyJSON mirrors the OTLP AnyValue oneof. proto3 JSON encodes int64 as a
// string and bytes as base64; the latter is unused by GenAI semconv.
type otlpAnyJSON struct {
	StringValue *string         `json:"stringValue,omitempty"`
	BoolValue   *bool           `json:"boolValue,omitempty"`
	IntValue    *json.Number    `json:"intValue,omitempty"`
	DoubleValue *otlpDouble     `json:"doubleValue,omitempty"`
	ArrayValue  *otlpArrayValue `json:"arrayValue,omitempty"`
	KvlistValue *otlpKvlist     `json:"kvlistValue,omitempty"`
}

// otlpDouble accepts every encoding proto3 JSON permits for a double field: a
// JSON number; one of the strings "NaN" / "Infinity" / "-Infinity" for the
// non-finite values a JSON number cannot express (protojson's own encoder
// emits exactly those); or a quoted numeric string such as "0.7" or "1e3",
// which the proto3 JSON mapping allows for a double field and protojson
// accepts. Without the string arms, one such attribute makes json.Unmarshal
// fail for the whole envelope and every span in the trace is lost. The special
// value is kept as its wire string rather than a Go NaN/Inf float64 because
// encoding/json refuses to marshal NaN/Inf, which would break the snapshot
// dump that embeds these attribute values.
type otlpDouble struct {
	num     float64
	special string
}

func (d *otlpDouble) UnmarshalJSON(b []byte) error {
	t := bytes.TrimSpace(b)
	if len(t) == 0 || t[0] != '"' {
		return json.Unmarshal(t, &d.num)
	}
	var s string
	if err := json.Unmarshal(t, &s); err != nil {
		return err
	}
	switch s {
	case "NaN", "Infinity", "-Infinity":
		d.special = s
		return nil
	}
	// Quoted numeric form ("0.7", "1e3"): the content must itself be a JSON
	// number literal, so Go-only spellings strconv.ParseFloat would also
	// accept ("nan", "inf", hex floats, underscores) stay rejected the way
	// protojson rejects them.
	if s != "" && s == strings.TrimSpace(s) {
		var n float64
		if err := json.Unmarshal([]byte(s), &n); err == nil {
			d.num = n
			return nil
		}
	}
	return fmt.Errorf("invalid double %q (want a number, NaN, Infinity or -Infinity)", s)
}

// any returns the value as it appears in the Span model: the wire string for a
// non-finite double, the number otherwise.
func (d otlpDouble) any() any {
	if d.special != "" {
		return d.special
	}
	return d.num
}

type otlpArrayValue struct {
	Values []otlpAnyJSON `json:"values"`
}

type otlpKvlist struct {
	Values []otlpKeyValue `json:"values"`
}

func convertEnvelope(env otlpEnvelope) ([]Span, error) {
	var out []Span
	for _, rs := range env.ResourceSpans {
		for _, ss := range rs.ScopeSpans {
			for _, sp := range ss.Spans {
				s, err := convertSpanJSON(sp)
				if err != nil {
					return nil, err
				}
				out = append(out, s)
			}
		}
	}
	return out, nil
}

func convertSpanJSON(sp otlpSpanJSON) (Span, error) {
	// Hex IDs are case-insensitive per the OTLP/JSON spec ("represented as
	// case-insensitive hex-encoded strings"; the spec's own example is
	// uppercase), so canonicalize to lowercase at the parse boundary — the
	// byID index, children map, orphan predicate, snapshot walks and -s
	// queries then compare IDs case-insensitively by construction. The proto
	// path already emits lowercase via hexEncode.
	spanID := strings.ToLower(sp.SpanID)
	start, err := parseNanoTime(string(sp.StartTimeUnixNano))
	if err != nil {
		return Span{}, fmt.Errorf("span %q (spanId %q): startTimeUnixNano: %w", sp.Name, spanID, err)
	}
	end, err := parseNanoTime(string(sp.EndTimeUnixNano))
	if err != nil {
		return Span{}, fmt.Errorf("span %q (spanId %q): endTimeUnixNano: %w", sp.Name, spanID, err)
	}
	s := Span{
		SpanID:   spanID,
		ParentID: strings.ToLower(sp.ParentSpanID),
		TraceID:  strings.ToLower(sp.TraceID),
		Kind:     spanKindFromWire(string(sp.Kind)),
		Name:     sp.Name,
		Start:    start,
		End:      end,
	}
	for _, kv := range sp.Attributes {
		s.Attrs = append(s.Attrs, KeyValue{Key: kv.Key, Value: anyJSONValue(kv.Value)})
	}

	op := s.AttrString("gen_ai.operation.name")
	switch op {
	case "chat", "text_completion", "embeddings":
		s.Role = RoleLLM
	case "execute_tool":
		s.Role = RoleTool
		s.ToolName = s.AttrString("gen_ai.tool.name")
	case "invoke_agent":
		s.Role = RoleAgent
	default:
		s.Role = inferRole(s.Name)
		// A span that fell back to name-based inference may still carry
		// gen_ai.tool.name (e.g. "tool.chat" with no gen_ai.operation.name);
		// lift it into ToolName so the span is not dropped from the tool-call
		// subgraph with an empty tool name.
		if s.Role == RoleTool {
			s.ToolName = s.AttrString("gen_ai.tool.name")
		}
	}

	s.Input = s.AttrString("gen_ai.request.content")
	if len(s.Input) == 0 {
		s.Input = s.AttrString("gen_ai.tool.input")
	}
	s.Output = s.AttrString("gen_ai.response.content")
	if len(s.Output) == 0 {
		s.Output = s.AttrString("gen_ai.tool.output")
	}

	if sp.Status != nil {
		s.Status = Status{
			Code:    statusCodeFromWire(string(sp.Status.Code)),
			Message: sp.Status.Message,
		}
	} else {
		s.Status = Status{Code: StatusUnset}
	}

	if a, ok := s.Attr("forkspan.intrusion"); ok {
		if b, _ := a.Value.(bool); b {
			s.Intrusion = true
		}
	}
	return s, nil
}

func anyJSONValue(v otlpAnyJSON) any {
	switch {
	case v.StringValue != nil:
		return *v.StringValue
	case v.BoolValue != nil:
		return *v.BoolValue
	case v.IntValue != nil:
		if i, err := v.IntValue.Int64(); err == nil {
			return i
		}
		return v.IntValue.String()
	case v.DoubleValue != nil:
		return v.DoubleValue.any()
	case v.ArrayValue != nil:
		var arr []any
		for _, e := range v.ArrayValue.Values {
			arr = append(arr, anyJSONValue(e))
		}
		return arr
	case v.KvlistValue != nil:
		m := map[string]any{}
		for _, kv := range v.KvlistValue.Values {
			m[kv.Key] = anyJSONValue(kv.Value)
		}
		return m
	}
	return nil
}

func spanKindFromString(k string) SpanKind {
	switch k {
	case "SPAN_KIND_INTERNAL":
		return SpanKindInternal
	case "SPAN_KIND_SERVER":
		return SpanKindServer
	case "SPAN_KIND_CLIENT":
		return SpanKindClient
	case "SPAN_KIND_PRODUCER":
		return SpanKindProducer
	case "SPAN_KIND_CONSUMER":
		return SpanKindConsumer
	}
	return SpanKindUnspecified
}

// spanKindFromWire resolves the OTLP/JSON wire form of a span kind: the spec
// mandates integer enums ("Values of enum fields MUST be encoded as integer
// values"), while the name-string forms used by the bundled sample trace and
// older proto3-JSON emitters stay accepted for compatibility.
func spanKindFromWire(k string) SpanKind {
	if n, err := strconv.Atoi(k); err == nil {
		switch n {
		case 1:
			return SpanKindInternal
		case 2:
			return SpanKindServer
		case 3:
			return SpanKindClient
		case 4:
			return SpanKindProducer
		case 5:
			return SpanKindConsumer
		}
		return SpanKindUnspecified
	}
	return spanKindFromString(k)
}

func statusCodeFromString(c string) StatusCode {
	switch c {
	case "STATUS_CODE_OK":
		return StatusOK
	case "STATUS_CODE_ERROR":
		return StatusError
	}
	return StatusUnset
}

// statusCodeFromWire resolves the OTLP/JSON wire form of a status code:
// integer enums per the spec, name strings for compatibility.
func statusCodeFromWire(c string) StatusCode {
	if n, err := strconv.Atoi(c); err == nil {
		switch n {
		case 1:
			return StatusOK
		case 2:
			return StatusError
		}
		return StatusUnset
	}
	return statusCodeFromString(c)
}

// parseNanoTime decodes an OTLP/JSON timestamp field into a time.Time per the
// proto3 JSON mapping for uint64: an absent field ("") is the zero time, an
// explicitly spelled 0 is OTLP's "unset" timestamp (matching nanoToTime(0)),
// and any other token must be a non-negative integer in decimal or exponent
// form (protojson normalizes e.g. 1.78528320016e18 to 1785283200160000000). A
// malformed value returns an error so the parse fails loudly instead of
// silently zeroing a timestamp and reordering spans.
func parseNanoTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	n, err := parseNanoUint(s)
	if err != nil {
		return time.Time{}, err
	}
	if n == 0 {
		return time.Time{}, nil
	}
	return time.Unix(0, int64(n)).UTC(), nil
}

// parseNanoUint parses a proto3-JSON uint64 timestamp token exactly: a decimal
// integer, or a JSON number with a fraction/exponent whose value is an integer
// in [0, MaxUint64]. The decimal is evaluated digit-by-digit rather than
// through float64, which cannot represent every nanosecond timestamp (e.g.
// 1.78528320017e18 would round to a multiple of 256).
func parseNanoUint(s string) (uint64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty timestamp")
	}
	if s[0] == '-' || s[0] == '+' {
		return 0, fmt.Errorf("timestamp %q is not a non-negative integer", s)
	}
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("timestamp %q is not a number", s)
	}
	digits := s[:i]
	fracLen := 0
	if i < len(s) && s[i] == '.' {
		i++
		fracStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == fracStart {
			return 0, fmt.Errorf("timestamp %q is not a number", s)
		}
		digits += s[fracStart:i]
		fracLen = i - fracStart
	}
	exp := 0
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		sign := 1
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			if s[i] == '-' {
				sign = -1
			}
			i++
		}
		expStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == expStart {
			return 0, fmt.Errorf("timestamp %q is not a number", s)
		}
		e, err := strconv.ParseInt(s[expStart:i], 10, 32)
		if err != nil || e > 1<<20 {
			return 0, fmt.Errorf("timestamp %q is out of range", s)
		}
		exp = sign * int(e)
	}
	if i != len(s) {
		return 0, fmt.Errorf("timestamp %q is not a number", s)
	}
	exp -= fracLen

	// A mantissa of all zeros is zero in any spelling (including 0e-5).
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return 0, nil
	}
	if exp < 0 {
		// The value is an integer only when the fraction contributes zeros.
		cut := -exp
		if cut > len(digits) {
			return 0, fmt.Errorf("timestamp %q is not an integer", s)
		}
		for j := len(digits) - cut; j < len(digits); j++ {
			if digits[j] != '0' {
				return 0, fmt.Errorf("timestamp %q is not an integer", s)
			}
		}
		digits = digits[:len(digits)-cut]
	} else if exp > 0 {
		if len(digits)+exp > 20 {
			return 0, fmt.Errorf("timestamp %q is out of range", s)
		}
		digits += strings.Repeat("0", exp)
	}
	n, err := strconv.ParseUint(digits, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("timestamp %q is out of range", s)
	}
	return n, nil
}

// ---- proto interop (in-memory OTLP TracesData → ForkSpan spans) ----
//
// FromTracesData converts an in-memory OTLP TracesData (the type emitted by
// an OTLP gRPC/HTTP collector) into ForkSpan spans. Networked collection is
// out of scope for v0.1, but this converter is the interop seam a future
// collector would call; it also keeps the go.opentelemetry.io/proto/otlp
// types as a first-class model.
func FromTracesData(td *otlp.TracesData) []Span {
	var out []Span
	for _, rs := range td.ResourceSpans {
		for _, ss := range rs.ScopeSpans {
			for _, sp := range ss.Spans {
				out = append(out, convertSpanProto(sp))
			}
		}
	}
	return out
}

func convertSpanProto(sp *otlp.Span) Span {
	s := Span{
		SpanID:   hexEncode(sp.SpanId),
		ParentID: hexEncode(sp.ParentSpanId),
		TraceID:  hexEncode(sp.TraceId),
		Kind:     spanKindFromProto(sp.Kind),
		Name:     sp.Name,
		Start:    nanoToTime(sp.StartTimeUnixNano),
		End:      nanoToTime(sp.EndTimeUnixNano),
	}
	for _, kv := range sp.Attributes {
		s.Attrs = append(s.Attrs, KeyValue{Key: kv.Key, Value: anyValue(kv.Value)})
	}
	op := s.AttrString("gen_ai.operation.name")
	switch op {
	case "chat", "text_completion", "embeddings":
		s.Role = RoleLLM
	case "execute_tool":
		s.Role = RoleTool
		s.ToolName = s.AttrString("gen_ai.tool.name")
	case "invoke_agent":
		s.Role = RoleAgent
	default:
		s.Role = inferRole(s.Name)
		// A span that fell back to name-based inference may still carry
		// gen_ai.tool.name (e.g. "tool.chat" with no gen_ai.operation.name);
		// lift it into ToolName so the span is not dropped from the tool-call
		// subgraph with an empty tool name.
		if s.Role == RoleTool {
			s.ToolName = s.AttrString("gen_ai.tool.name")
		}
	}
	s.Input = s.AttrString("gen_ai.request.content")
	if len(s.Input) == 0 {
		s.Input = s.AttrString("gen_ai.tool.input")
	}
	s.Output = s.AttrString("gen_ai.response.content")
	if len(s.Output) == 0 {
		s.Output = s.AttrString("gen_ai.tool.output")
	}
	if sp.Status != nil {
		s.Status = Status{Code: statusCodeFromProto(sp.Status.Code), Message: sp.Status.Message}
	} else {
		s.Status = Status{Code: StatusUnset}
	}
	if a, ok := s.Attr("forkspan.intrusion"); ok {
		if b, _ := a.Value.(bool); b {
			s.Intrusion = true
		}
	}
	return s
}

func attrString(kvs []*cmn.KeyValue, key string) string {
	for _, kv := range kvs {
		if kv.Key == key {
			if v := anyValue(kv.Value); v != nil {
				if s, ok := v.(string); ok {
					return s
				}
			}
		}
	}
	return ""
}

func spanKindFromProto(k otlp.Span_SpanKind) SpanKind {
	switch k {
	case otlp.Span_SPAN_KIND_INTERNAL:
		return SpanKindInternal
	case otlp.Span_SPAN_KIND_SERVER:
		return SpanKindServer
	case otlp.Span_SPAN_KIND_CLIENT:
		return SpanKindClient
	case otlp.Span_SPAN_KIND_PRODUCER:
		return SpanKindProducer
	case otlp.Span_SPAN_KIND_CONSUMER:
		return SpanKindConsumer
	}
	return SpanKindUnspecified
}

func statusCodeFromProto(c otlp.Status_StatusCode) StatusCode {
	switch c {
	case otlp.Status_STATUS_CODE_OK:
		return StatusOK
	case otlp.Status_STATUS_CODE_ERROR:
		return StatusError
	}
	return StatusUnset
}

func nanoToTime(ns uint64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, int64(ns)).UTC()
}

// anyValue projects an OTLP AnyValue oneof into a native Go value.
func anyValue(v *cmn.AnyValue) any {
	if v == nil {
		return nil
	}
	switch x := v.Value.(type) {
	case *cmn.AnyValue_StringValue:
		return x.StringValue
	case *cmn.AnyValue_BoolValue:
		return x.BoolValue
	case *cmn.AnyValue_IntValue:
		return x.IntValue
	case *cmn.AnyValue_DoubleValue:
		return x.DoubleValue
	case *cmn.AnyValue_BytesValue:
		return x.BytesValue
	case *cmn.AnyValue_ArrayValue:
		var arr []any
		for _, e := range x.ArrayValue.Values {
			arr = append(arr, anyValue(e))
		}
		return arr
	case *cmn.AnyValue_KvlistValue:
		m := map[string]any{}
		for _, kv := range x.KvlistValue.Values {
			m[kv.Key] = anyValue(kv.Value)
		}
		return m
	}
	return nil
}

// hexEncode lower-case hex-encodes an OTLP id field (which protojson decodes
// from the JSON hex string into a raw byte slice on the proto path).
func hexEncode(b []byte) string {
	const hexc = "0123456789abcdef"
	if len(b) == 0 {
		return ""
	}
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = hexc[c>>4]
		out[i*2+1] = hexc[c&0x0f]
	}
	return string(out)
}

func inferRole(name string) GenAIRole {
	switch {
	// Tool hints take precedence over the bare "chat" substring so a span
	// named e.g. "tool.chat" (with no gen_ai.operation.name) is classified
	// Tool, not LLM — otherwise its gen_ai.tool.name would be dropped and the
	// span silently excluded from the tool-call subgraph. Genuine LLM spans
	// ("llm.chat", "chat") carry no "tool" substring and still match LLM.
	case contains(name, "tool.call"), contains(name, "execute_tool"), contains(name, "tool"):
		return RoleTool
	case contains(name, "llm.chat"), contains(name, "llm"), contains(name, "chat"):
		return RoleLLM
	case contains(name, "agent.invoke"), contains(name, "invoke_agent"), contains(name, "agent"):
		return RoleAgent
	}
	return RoleUnknown
}

func contains(s, sub string) bool {
	if len(sub) == 0 {
		return false
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
