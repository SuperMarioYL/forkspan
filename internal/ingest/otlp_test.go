package ingest

import (
	"encoding/json"
	"testing"
	"time"
)

const samplePath = "../../testdata/sample-compromised-trace.json"

func loadSample(t *testing.T) *Tree {
	t.Helper()
	tr, err := LoadFile(samplePath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	return tr
}

func TestLoadBytes_ParsesAllSpans(t *testing.T) {
	tr := loadSample(t)
	// The fixture has 6 spans: 1 agent + 2 llm + 3 tool calls.
	if got := len(tr.Spans); got != 6 {
		t.Fatalf("len(Spans) = %d, want 6", got)
	}
}

func TestTree_RootsAndChildren(t *testing.T) {
	tr := loadSample(t)
	roots := tr.Roots()
	if len(roots) != 1 {
		t.Fatalf("len(Roots) = %d, want 1", len(roots))
	}
	if roots[0] != "0102030405060708" {
		t.Fatalf("root = %s, want 0102030405060708", roots[0])
	}
	kids := tr.Children("0102030405060708")
	// agent.invoke has two children: the intrusion llm.chat and the benign llm.chat.
	if len(kids) != 2 {
		t.Fatalf("root children = %d, want 2", len(kids))
	}
}

func TestSpan_GenAIRoleDerivedFromAttributes(t *testing.T) {
	tr := loadSample(t)
	cases := map[string]GenAIRole{
		"0102030405060708": RoleAgent, // agent.invoke → invoke_agent
		"0a0b0c0d0e0f0a0b": RoleLLM,   // llm.chat → chat (intrusion span)
		"1112131415161718": RoleTool,  // tool.call.bash → execute_tool
		"2122232425262728": RoleTool,  // tool.call.http
		"4142434445464748": RoleTool,  // tool.call.search
	}
	for id, want := range cases {
		s := tr.Get(id)
		if s == nil {
			t.Fatalf("missing span %s", id)
		}
		if s.Role != want {
			t.Errorf("span %s role = %q, want %q", id, s.Role, want)
		}
	}
}

func TestSpan_ToolNameLifted(t *testing.T) {
	tr := loadSample(t)
	bash := tr.Get("1112131415161718")
	if bash.ToolName != "bash" {
		t.Errorf("bash.ToolName = %q, want bash", bash.ToolName)
	}
	if !bash.IsToolCall() {
		t.Error("bash span should be a tool call")
	}
}

func TestIntrusionSpan_PreMarked(t *testing.T) {
	tr := loadSample(t)
	got := tr.IntrusionSpan()
	if got != "0a0b0c0d0e0f0a0b" {
		t.Fatalf("IntrusionSpan = %s, want 0a0b0c0d0e0f0a0b", got)
	}
	if !tr.Get(got).Intrusion {
		t.Error("intrusion span should carry Intrusion=true")
	}
}

func TestLoadBytes_RejectsEmpty(t *testing.T) {
	if _, err := LoadBytes(nil); err == nil {
		t.Error("LoadBytes(nil) should error")
	}
}

func TestToolCalls_OrderedByStart(t *testing.T) {
	tr := loadSample(t)
	tc := tr.ToolCalls()
	if len(tc) != 3 {
		t.Fatalf("len(ToolCalls) = %d, want 3", len(tc))
	}
	// bash starts before http before search.
	want := []string{"1112131415161718", "2122232425262728", "4142434445464748"}
	for i, w := range want {
		if tc[i].SpanID != w {
			t.Errorf("ToolCalls[%d] = %s, want %s", i, tc[i].SpanID, w)
		}
	}
}

// TestInferRole_ToolPrecedenceOverChat is the regression test for
// fix-inferrole-tool-misclass: a span named "tool.chat" with no
// gen_ai.operation.name must classify as Tool (not LLM) and lift its
// gen_ai.tool.name, so it is not silently dropped from the tool-call
// subgraph. Genuine LLM spans ("llm.chat" / "chat") keep their classification.
func TestInferRole_ToolPrecedenceOverChat(t *testing.T) {
	const toolChatTrace = `{
	  "resourceSpans": [{
	    "scopeSpans": [{
	      "spans": [{
	        "traceId": "00112233445566778899aabbccddeeff",
	        "spanId": "99aa99aa99aa99aa",
	        "name": "tool.chat",
	        "kind": "SPAN_KIND_CLIENT",
	        "startTimeUnixNano": "1785283200100000000",
	        "endTimeUnixNano": "1785283200150000000",
	        "attributes": [
	          { "key": "gen_ai.system", "value": { "stringValue": "demo" } },
	          { "key": "gen_ai.tool.name", "value": { "stringValue": "chat-tool" } }
	        ],
	        "status": { "code": "STATUS_CODE_OK" }
	      }]
	    }]
	  }]
	}`
	tr, err := LoadBytes([]byte(toolChatTrace))
	if err != nil {
		t.Fatalf("LoadBytes: %v", err)
	}
	s := tr.Get("99aa99aa99aa99aa")
	if s == nil {
		t.Fatal("missing span")
	}
	if s.Role != RoleTool {
		t.Errorf("tool.chat Role = %q, want %q (Tool must win over bare \"chat\")", s.Role, RoleTool)
	}
	if s.ToolName != "chat-tool" {
		t.Errorf("ToolName = %q, want \"chat-tool\" (gen_ai.tool.name must lift in the fallback path)", s.ToolName)
	}
	if !s.IsToolCall() {
		t.Error("span should be a tool call (must stay in the tool-call subgraph)")
	}
	// Genuine LLM spans with no gen_ai.operation.name must still classify LLM.
	for _, name := range []string{"llm.chat", "chat"} {
		llmTrace := `{
		  "resourceSpans": [{
		    "scopeSpans": [{
		      "spans": [{
		        "traceId": "00112233445566778899aabbccddeeff",
		        "spanId": "aa11aa11aa11aa11",
		        "name": "` + name + `",
		        "kind": "SPAN_KIND_INTERNAL",
		        "startTimeUnixNano": "1785283200100000000",
		        "endTimeUnixNano": "1785283200150000000",
		        "attributes": [
		          { "key": "gen_ai.system", "value": { "stringValue": "demo" } }
		        ],
		        "status": { "code": "STATUS_CODE_OK" }
		      }]
		    }]
		  }]
		}`
		lt, err := LoadBytes([]byte(llmTrace))
		if err != nil {
			t.Fatalf("LoadBytes(%q): %v", name, err)
		}
		l := lt.Get("aa11aa11aa11aa11")
		if l.Role != RoleLLM {
			t.Errorf("%q Role = %q, want %q (genuine LLM classification must be preserved)", name, l.Role, RoleLLM)
		}
	}
}

// TestLoadBytes_ModelInvocationOperationsClassifiedLLM is the regression test
// for fix-genai-operation-role-mapping: the OTel-GenAI semconv defines
// text_completion and embeddings alongside chat / execute_tool / invoke_agent,
// and a conforming exporter names the span "{operation} {model}". Pre-fix the
// role switch only knew chat/execute_tool/invoke_agent, so these fell through to
// inferRole(name) — where "text_completion frontier-lab-8b" matches neither
// "chat" nor "llm" — and the span rendered as RoleUnknown ("[span]") in
// `inspect --list` instead of RoleLLM.
func TestLoadBytes_ModelInvocationOperationsClassifiedLLM(t *testing.T) {
	cases := []struct{ op, name string }{
		{"text_completion", "text_completion frontier-lab-8b"},
		{"embeddings", "embeddings text-embedding-3"},
	}
	for _, tc := range cases {
		trace := `{
		  "resourceSpans": [{
		    "scopeSpans": [{
		      "spans": [{
		        "traceId": "00112233445566778899aabbccddeeff",
		        "spanId": "77cc77cc77cc77cc",
		        "name": "` + tc.name + `",
		        "kind": "SPAN_KIND_INTERNAL",
		        "startTimeUnixNano": "1785283200100000000",
		        "endTimeUnixNano": "1785283200150000000",
		        "attributes": [
		          { "key": "gen_ai.system", "value": { "stringValue": "demo" } },
		          { "key": "gen_ai.operation.name", "value": { "stringValue": "` + tc.op + `" } }
		        ],
		        "status": { "code": "STATUS_CODE_OK" }
		      }]
		    }]
		  }]
		}`
		tr, err := LoadBytes([]byte(trace))
		if err != nil {
			t.Fatalf("LoadBytes(%s): %v", tc.op, err)
		}
		s := tr.Get("77cc77cc77cc77cc")
		if s == nil {
			t.Fatalf("missing span for %s", tc.op)
		}
		if s.Role != RoleLLM {
			t.Errorf("gen_ai.operation.name=%q (span %q) Role = %q, want %q", tc.op, tc.name, s.Role, RoleLLM)
		}
		if s.IsToolCall() {
			t.Errorf("gen_ai.operation.name=%q must not classify as a tool call", tc.op)
		}
	}
}

// TestLoadBytes_NonFiniteDoubleValueForms is the regression test for
// fix-nonfinite-double-value-parse: proto3 JSON encodes the non-finite doubles
// as the strings "NaN" / "Infinity" / "-Infinity" (verified against
// google.golang.org/protobuf's own JSON encoder), so a spec-legal non-finite
// double attribute must not abort the whole parse. Pre-fix the wire struct typed
// doubleValue as *float64, so one such attribute made json.Unmarshal fail with
// "cannot unmarshal string into Go struct field ... doubleValue of type float64"
// and the entire trace was lost.
func TestLoadBytes_NonFiniteDoubleValueForms(t *testing.T) {
	for _, special := range []string{"NaN", "Infinity", "-Infinity"} {
		trace := `{
		  "resourceSpans": [{
		    "scopeSpans": [{
		      "spans": [{
		        "traceId": "00112233445566778899aabbccddeeff",
		        "spanId": "88dd88dd88dd88dd",
		        "name": "llm.chat",
		        "kind": "SPAN_KIND_INTERNAL",
		        "startTimeUnixNano": "1785283200100000000",
		        "endTimeUnixNano": "1785283200150000000",
		        "attributes": [
		          { "key": "gen_ai.system", "value": { "stringValue": "demo" } },
		          { "key": "gen_ai.operation.name", "value": { "stringValue": "chat" } },
		          { "key": "gen_ai.request.temperature", "value": { "doubleValue": "` + special + `" } }
		        ],
		        "status": { "code": "STATUS_CODE_OK" }
		      }]
		    }]
		  }]
		}`
		tr, err := LoadBytes([]byte(trace))
		if err != nil {
			t.Fatalf("LoadBytes(doubleValue=%q): %v (one non-finite attribute must not lose the trace)", special, err)
		}
		s := tr.Get("88dd88dd88dd88dd")
		if s == nil {
			t.Fatalf("span lost for doubleValue=%q", special)
		}
		// The value is kept as its wire string: encoding/json cannot marshal a
		// Go NaN/Inf, so the snapshot must stay marshallable.
		if got := s.AttrString("gen_ai.request.temperature"); got != special {
			t.Errorf("doubleValue=%q: attr value = %q, want the wire string %q", special, got, special)
		}
		if _, err := json.Marshal(s); err != nil {
			t.Errorf("doubleValue=%q: span must stay JSON-marshalable: %v", special, err)
		}
	}
}

// TestLoadBytes_FiniteDoubleValueUnchanged guards the non-regressed half of
// fix-nonfinite-double-value-parse: a finite double still parses as a number
// (not the wire token string), and a non-numeric string form is still rejected
// rather than silently accepted.
func TestLoadBytes_FiniteDoubleValueUnchanged(t *testing.T) {
	const finiteTrace = `{
	  "resourceSpans": [{
	    "scopeSpans": [{
	      "spans": [{
	        "traceId": "00112233445566778899aabbccddeeff",
	        "spanId": "88dd88dd88dd88dd",
	        "name": "llm.chat",
	        "kind": "SPAN_KIND_INTERNAL",
	        "startTimeUnixNano": "1785283200100000000",
	        "endTimeUnixNano": "1785283200150000000",
	        "attributes": [
	          { "key": "gen_ai.request.temperature", "value": { "doubleValue": 0.7 } }
	        ],
	        "status": { "code": "STATUS_CODE_OK" }
	      }]
	    }]
	  }]
	}`
	tr, err := LoadBytes([]byte(finiteTrace))
	if err != nil {
		t.Fatalf("LoadBytes(finite double): %v", err)
	}
	kv, ok := tr.Get("88dd88dd88dd88dd").Attr("gen_ai.request.temperature")
	if !ok {
		t.Fatal("missing temperature attribute")
	}
	if f, isFloat := kv.Value.(float64); !isFloat || f != 0.7 {
		t.Errorf("finite doubleValue = %#v, want float64(0.7)", kv.Value)
	}

	const bogusTrace = `{
	  "resourceSpans": [{
	    "scopeSpans": [{
	      "spans": [{
	        "traceId": "00112233445566778899aabbccddeeff",
	        "spanId": "88dd88dd88dd88dd",
	        "name": "llm.chat",
	        "attributes": [
	          { "key": "gen_ai.request.temperature", "value": { "doubleValue": "lukewarm" } }
	        ]
	      }]
	    }]
	  }]
	}`
	if _, err := LoadBytes([]byte(bogusTrace)); err == nil {
		t.Error("a non-numeric doubleValue string must still be rejected, not silently accepted")
	}
}

// TestLoadBytes_RejectsEmptySpanID is the regression test for
// fix-empty-span-id-hijacks-root-sentinel (parse boundary): spanId is the
// identity every surface keys on and "" is the model's "no parent" sentinel, so
// an export containing a span record without one must be reported instead of
// ingested. Pre-fix the record was indexed as byID[""], which made every real
// root's empty parentSpanId resolve to it (phantom ancestors) and re-parented
// the fragment into another span's subtree.
func TestLoadBytes_RejectsEmptySpanID(t *testing.T) {
	const trace = `{
	  "resourceSpans": [{
	    "scopeSpans": [{
	      "spans": [
	        {
	          "traceId": "00112233445566778899aabbccddeeff",
	          "spanId": "aaaa0000aaaa0000",
	          "name": "agent.invoke",
	          "startTimeUnixNano": "1785283200000000000"
	        },
	        {
	          "traceId": "00112233445566778899aabbccddeeff",
	          "spanId": "",
	          "parentSpanId": "aaaa0000aaaa0000",
	          "name": "unidentified.fragment",
	          "startTimeUnixNano": "1785283200100000000"
	        }
	      ]
	    }]
	  }]
	}`
	_, err := LoadBytes([]byte(trace))
	if err == nil {
		t.Fatal("LoadBytes must reject a span record with an empty spanId, not ingest it")
	}
	if !contains(err.Error(), "spanId") {
		t.Errorf("error = %q, want it to name the empty spanId", err)
	}
}

// TestNewTree_EmptySpanIDNotIndexed is the model-level guard for
// fix-empty-span-id-hijacks-root-sentinel: even when a caller hands NewTree a
// span with no id (the proto/interop seam bypasses the LoadBytes check), the
// empty id must never become a lookup key or a child edge, so every root keeps
// exactly the ancestors it recorded.
func TestNewTree_EmptySpanIDNotIndexed(t *testing.T) {
	tr := NewTree([]Span{
		{SpanID: "aaaa0000aaaa0000", Name: "agent.invoke"},
		{SpanID: "", ParentID: "aaaa0000aaaa0000", Name: "unidentified.fragment"},
	})
	if tr.Get("") != nil {
		t.Fatal(`Tree.Get("") must be nil: "" is the no-parent sentinel, never a span id`)
	}
	roots := tr.Roots()
	if len(roots) != 1 || roots[0] != "aaaa0000aaaa0000" {
		t.Fatalf("Roots = %v, want only [aaaa0000aaaa0000]", roots)
	}
	for _, kid := range tr.Children("aaaa0000aaaa0000") {
		if kid == "" {
			t.Error(`Children must not contain the empty id`)
		}
	}
}

// TestLoadBytes_QuotedDoubleValueStrings is the regression test for
// fix-quoted-double-value-parse: proto3 JSON permits a double field to carry a
// quoted numeric string (the reference protojson decoder accepts "0.7" / "1e3"),
// so one such attribute must parse into the number instead of aborting the
// whole envelope. Pre-fix otlpDouble.UnmarshalJSON rejected every string except
// NaN/Infinity/-Infinity, so LoadBytes failed with `invalid double "0.7"` and
// zero spans were ingested.
func TestLoadBytes_QuotedDoubleValueStrings(t *testing.T) {
	cases := []struct {
		token string
		want  float64
	}{
		{`"0.7"`, 0.7},
		{`"1e3"`, 1000},
	}
	for _, tc := range cases {
		trace := `{
		  "resourceSpans": [{
		    "scopeSpans": [{
		      "spans": [{
		        "traceId": "00112233445566778899aabbccddeeff",
		        "spanId": "88dd88dd88dd88dd",
		        "name": "llm.chat",
		        "attributes": [
		          { "key": "gen_ai.request.temperature", "value": { "doubleValue": ` + tc.token + ` } }
		        ]
		      }]
		    }]
		  }]
		}`
		tr, err := LoadBytes([]byte(trace))
		if err != nil {
			t.Fatalf("LoadBytes(doubleValue=%s): %v (a quoted numeric double is valid proto3 JSON)", tc.token, err)
		}
		kv, ok := tr.Get("88dd88dd88dd88dd").Attr("gen_ai.request.temperature")
		if !ok {
			t.Fatalf("missing temperature attribute for doubleValue=%s", tc.token)
		}
		f, isFloat := kv.Value.(float64)
		if !isFloat || f != tc.want {
			t.Errorf("doubleValue=%s = %#v, want float64(%v)", tc.token, kv.Value, tc.want)
		}
	}

	// Go-only spellings strconv.ParseFloat would also accept must stay rejected
	// the way protojson rejects them; a non-numeric string is the same class.
	for _, token := range []string{`"nan"`, `"inf"`, `"0x1p2"`, `"lukewarm"`} {
		trace := `{
		  "resourceSpans": [{
		    "scopeSpans": [{
		      "spans": [{
		        "traceId": "00112233445566778899aabbccddeeff",
		        "spanId": "88dd88dd88dd88dd",
		        "name": "llm.chat",
		        "attributes": [
		          { "key": "gen_ai.request.temperature", "value": { "doubleValue": ` + token + ` } }
		        ]
		      }]
		    }]
		  }]
		}`
		if _, err := LoadBytes([]byte(trace)); err == nil {
			t.Errorf("doubleValue=%s must be rejected, not silently accepted", token)
		}
	}
}

// TestLoadBytes_ExplicitZeroTimestampIsUnset is the regression test for the
// explicit-zero half of fix-otlp-timestamp-decoding: an explicitly spelled 0
// (number or string) is OTLP's "unset" timestamp and must decode to the zero
// time, matching an omitted field and nanoToTime(0) — not 1970-01-01 (which
// also made an explicit zero endTime precede a real start, yielding a negative
// Duration).
func TestLoadBytes_ExplicitZeroTimestampIsUnset(t *testing.T) {
	cases := []struct {
		name  string
		start string
		end   string
	}{
		{"numeric zero start", `"startTimeUnixNano": 0,`, `"endTimeUnixNano": "1785283200600000000"`},
		{"string zero start", `"startTimeUnixNano": "0",`, `"endTimeUnixNano": "1785283200600000000"`},
		{"explicit zero end", `"startTimeUnixNano": "1785283200000000000",`, `"endTimeUnixNano": 0`},
	}
	for _, tc := range cases {
		trace := `{
		  "resourceSpans": [{
		    "scopeSpans": [{
		      "spans": [{
		        "traceId": "00112233445566778899aabbccddeeff",
		        "spanId": "55ee55ee55ee55ee",
		        "name": "llm.chat",
		        ` + tc.start + `
		        ` + tc.end + `
		      }]
		    }]
		  }]
		}`
		tr, err := LoadBytes([]byte(trace))
		if err != nil {
			t.Fatalf("%s: LoadBytes: %v", tc.name, err)
		}
		s := tr.Get("55ee55ee55ee55ee")
		if s == nil {
			t.Fatalf("%s: span not indexed", tc.name)
		}
		if tc.name == "explicit zero end" {
			if !s.End.IsZero() {
				t.Errorf("%s: End = %v, want the zero time (explicit 0 means unset)", tc.name, s.End)
			}
			if got := s.Duration(); got != 0 {
				t.Errorf("%s: Duration = %v, want 0", tc.name, got)
			}
			continue
		}
		if !s.Start.IsZero() {
			t.Errorf("%s: Start = %v, want the zero time (explicit 0 means unset)", tc.name, s.Start)
		}
	}
}

// TestLoadBytes_ExponentTimestampForms is the regression test for the
// exponent half of fix-otlp-timestamp-decoding: proto3 JSON accepts a uint64 as
// a JSON number, and numbers may be spelled with an exponent. The values must
// be decoded exactly (not via float64, whose 53-bit mantissa rounds
// 1.78528320017e18) and must keep start order. The fixture serializes the later
// tool first, so a zeroed (or rounded) decode also reorders the siblings.
func TestLoadBytes_ExponentTimestampForms(t *testing.T) {
	const trace = `{
	  "resourceSpans": [{
	    "scopeSpans": [{
	      "spans": [
	        {
	          "traceId": "00112233445566778899aabbccddeeff",
	          "spanId": "2222222222222222",
	          "parentSpanId": "aaaaaaaaaaaaaaaa",
	          "name": "execute_tool http",
	          "startTimeUnixNano": "1.78528320017e18",
	          "endTimeUnixNano": 1.78528320018e18,
	          "attributes": [
	            { "key": "gen_ai.operation.name", "value": { "stringValue": "execute_tool" } },
	            { "key": "gen_ai.tool.name", "value": { "stringValue": "http" } }
	          ]
	        },
	        {
	          "traceId": "00112233445566778899aabbccddeeff",
	          "spanId": "1111111111111111",
	          "parentSpanId": "aaaaaaaaaaaaaaaa",
	          "name": "execute_tool bash",
	          "startTimeUnixNano": 1.78528320016e18,
	          "endTimeUnixNano": "1.785283200165e18",
	          "attributes": [
	            { "key": "gen_ai.operation.name", "value": { "stringValue": "execute_tool" } },
	            { "key": "gen_ai.tool.name", "value": { "stringValue": "bash" } }
	          ]
	        },
	        {
	          "traceId": "00112233445566778899aabbccddeeff",
	          "spanId": "aaaaaaaaaaaaaaaa",
	          "name": "agent.invoke",
	          "startTimeUnixNano": "1785283200000000000"
	        }
	      ]
	    }]
	  }]
	}`
	tr, err := LoadBytes([]byte(trace))
	if err != nil {
		t.Fatalf("LoadBytes: %v (exponent-form timestamps are valid proto3 JSON)", err)
	}
	bash, http := tr.Get("1111111111111111"), tr.Get("2222222222222222")
	if bash == nil || http == nil {
		t.Fatal("tool spans not indexed")
	}
	checks := []struct {
		name      string
		got, want time.Time
	}{
		{"bash start", bash.Start, time.Unix(0, 1785283200160000000).UTC()},
		{"bash end", bash.End, time.Unix(0, 1785283200165000000).UTC()},
		{"http start", http.Start, time.Unix(0, 1785283200170000000).UTC()},
		{"http end", http.End, time.Unix(0, 1785283200180000000).UTC()},
	}
	for _, c := range checks {
		if !c.got.Equal(c.want) {
			t.Errorf("%s = %v (%d), want %v (%d)", c.name, c.got, c.got.UnixNano(), c.want, c.want.UnixNano())
		}
	}
	// Start order is preserved: bash (…016) before http (…017), even though the
	// export listed http first.
	kids := tr.Children("aaaaaaaaaaaaaaaa")
	if len(kids) != 2 || kids[0] != "1111111111111111" || kids[1] != "2222222222222222" {
		t.Errorf("Children = %v, want [1111111111111111 2222222222222222] (start order)", kids)
	}
	tc := tr.ToolCalls()
	if len(tc) != 2 || tc[0].SpanID != "1111111111111111" || tc[1].SpanID != "2222222222222222" {
		t.Errorf("ToolCalls = %v, want bash before http (start order)", tc)
	}
}

// TestLoadBytes_MalformedTimestampRejected is the regression test for the
// malformed-token half of fix-otlp-timestamp-decoding: a token that is not a
// non-negative integer timestamp must fail the parse loudly, naming the span
// and field. Pre-fix parseNanoTime returned the zero time on any ParseUint
// failure, so the command exited 0 with a silently zeroed (and reordered) span.
func TestLoadBytes_MalformedTimestampRejected(t *testing.T) {
	cases := []struct {
		name  string
		field string
		value string
	}{
		{"garbage start", "startTimeUnixNano", `"not-a-number"`},
		{"negative start", "startTimeUnixNano", `"-1"`},
		{"fractional start", "startTimeUnixNano", `"1.5"`},
		{"garbage end", "endTimeUnixNano", `"not-a-number"`},
	}
	for _, tc := range cases {
		startField, endField := `"startTimeUnixNano": "1785283200000000000"`, `"endTimeUnixNano": "1785283200600000000"`
		if tc.field == "startTimeUnixNano" {
			startField = `"startTimeUnixNano": ` + tc.value
		} else {
			endField = `"endTimeUnixNano": ` + tc.value
		}
		trace := `{
		  "resourceSpans": [{
		    "scopeSpans": [{
		      "spans": [{
		        "traceId": "00112233445566778899aabbccddeeff",
		        "spanId": "66ff66ff66ff66ff",
		        "name": "llm.chat",
		        ` + startField + `,
		        ` + endField + `
		      }]
		    }]
		  }]
		}`
		_, err := LoadBytes([]byte(trace))
		if err == nil {
			t.Errorf("%s: LoadBytes must reject a malformed timestamp, not zero it silently", tc.name)
			continue
		}
		if !contains(err.Error(), "66ff66ff66ff66ff") {
			t.Errorf("%s: error = %q, want it to name the offending span id", tc.name, err)
		}
		if !contains(err.Error(), tc.field) {
			t.Errorf("%s: error = %q, want it to name the offending field %q", tc.name, err, tc.field)
		}
	}
}

// TestLoadBytes_RejectsDuplicateSpanID is the regression test for
// fix-duplicate-span-id-rejected: NewTree indexes byID last-write-wins, so two
// records sharing a spanId silently made the first one unreachable by id (lost
// from --list and snapshots while -s still exited 0). The parse boundary must
// reject the duplicate, naming the id, and leave unique-id traces unchanged.
func TestLoadBytes_RejectsDuplicateSpanID(t *testing.T) {
	const dupTrace = `{
	  "resourceSpans": [{
	    "scopeSpans": [{
	      "spans": [
	        {
	          "traceId": "00112233445566778899aabbccddeeff",
	          "spanId": "aaaaaaaaaaaaaaaa",
	          "name": "agent.invoke",
	          "startTimeUnixNano": "1785283200000000000"
	        },
	        {
	          "traceId": "00112233445566778899aabbccddeeff",
	          "spanId": "bbbbbbbbbbbbbbbb",
	          "parentSpanId": "aaaaaaaaaaaaaaaa",
	          "name": "llm.chat",
	          "startTimeUnixNano": "1785283200100000000"
	        },
	        {
	          "traceId": "00112233445566778899aabbccddeeff",
	          "spanId": "aaaaaaaaaaaaaaaa",
	          "parentSpanId": "bbbbbbbbbbbbbbbb",
	          "name": "tool.call.bash",
	          "startTimeUnixNano": "1785283200200000000"
	        }
	      ]
	    }]
	  }]
	}`
	_, err := LoadBytes([]byte(dupTrace))
	if err == nil {
		t.Fatal("LoadBytes must reject two spans sharing a spanId, not overwrite one")
	}
	if !contains(err.Error(), "aaaaaaaaaaaaaaaa") {
		t.Errorf("error = %q, want it to name the duplicate spanId", err)
	}

	// Control: the same trace with distinct span ids parses and resolves each
	// span by its own id.
	const uniqueTrace = `{
	  "resourceSpans": [{
	    "scopeSpans": [{
	      "spans": [
	        {
	          "traceId": "00112233445566778899aabbccddeeff",
	          "spanId": "aaaaaaaaaaaaaaaa",
	          "name": "agent.invoke",
	          "startTimeUnixNano": "1785283200000000000"
	        },
	        {
	          "traceId": "00112233445566778899aabbccddeeff",
	          "spanId": "bbbbbbbbbbbbbbbb",
	          "parentSpanId": "aaaaaaaaaaaaaaaa",
	          "name": "llm.chat",
	          "startTimeUnixNano": "1785283200100000000"
	        },
	        {
	          "traceId": "00112233445566778899aabbccddeeff",
	          "spanId": "cccccccccccccccc",
	          "parentSpanId": "bbbbbbbbbbbbbbbb",
	          "name": "tool.call.bash",
	          "startTimeUnixNano": "1785283200200000000"
	        }
	      ]
	    }]
	  }]
	}`
	tr, err := LoadBytes([]byte(uniqueTrace))
	if err != nil {
		t.Fatalf("LoadBytes(unique ids): %v", err)
	}
	if len(tr.Spans) != 3 {
		t.Fatalf("len(Spans) = %d, want 3", len(tr.Spans))
	}
	if s := tr.Get("aaaaaaaaaaaaaaaa"); s == nil || s.Name != "agent.invoke" {
		t.Errorf("Get(aaaaaaaa...) = %v, want the agent.invoke span", s)
	}
}

// equalStartTrace builds the equal-start tie-order fixture with the two
// sibling tool spans serialized in the requested order: "ab" = bash then http,
// "ba" = http then bash, "split" = parent in one resourceSpans and the tools
// (http then bash) in a second. Every serialization describes the same span
// set: agent root aaaa…, bash 1111…, http 2222…, both tools starting at the
// same nanosecond.
func equalStartTrace(order string) string {
	parent := `{
	  "traceId": "00112233445566778899aabbccddeeff",
	  "spanId": "aaaaaaaaaaaaaaaa",
	  "name": "agent.invoke",
	  "startTimeUnixNano": "1785283200000000000",
	  "attributes": [
	    { "key": "gen_ai.operation.name", "value": { "stringValue": "invoke_agent" } }
	  ]
	}`
	bash := `{
	  "traceId": "00112233445566778899aabbccddeeff",
	  "spanId": "1111111111111111",
	  "parentSpanId": "aaaaaaaaaaaaaaaa",
	  "name": "execute_tool bash",
	  "startTimeUnixNano": "1785283200200000000",
	  "attributes": [
	    { "key": "gen_ai.operation.name", "value": { "stringValue": "execute_tool" } },
	    { "key": "gen_ai.tool.name", "value": { "stringValue": "bash" } }
	  ]
	}`
	http := `{
	  "traceId": "00112233445566778899aabbccddeeff",
	  "spanId": "2222222222222222",
	  "parentSpanId": "aaaaaaaaaaaaaaaa",
	  "name": "execute_tool http",
	  "startTimeUnixNano": "1785283200200000000",
	  "attributes": [
	    { "key": "gen_ai.operation.name", "value": { "stringValue": "execute_tool" } },
	    { "key": "gen_ai.tool.name", "value": { "stringValue": "http" } }
	  ]
	}`
	switch order {
	case "ab":
		return `{"resourceSpans":[{"scopeSpans":[{"spans":[` + parent + `,` + bash + `,` + http + `]}]}]}`
	case "ba":
		return `{"resourceSpans":[{"scopeSpans":[{"spans":[` + parent + `,` + http + `,` + bash + `]}]}]}`
	case "split":
		return `{"resourceSpans":[{"scopeSpans":[{"spans":[` + parent + `]}]},{"scopeSpans":[{"spans":[` + http + `,` + bash + `]}]}]}`
	}
	panic("unknown order " + order)
}

// TestTree_EqualStartOrderDeterministic is the regression test for
// fix-tie-order-deterministic: two sibling spans sharing one startTimeUnixNano
// must order by spanId regardless of the export's raw array order or
// resourceSpans batching. Pre-fix every sort compared Start alone with a stable
// sort, so the equal-start pair kept the raw JSON order and the same span set
// rendered/serialized differently per collector.
func TestTree_EqualStartOrderDeterministic(t *testing.T) {
	wantTools := []string{"1111111111111111", "2222222222222222"}
	wantKids := []string{"1111111111111111", "2222222222222222"}
	for _, order := range []string{"ab", "ba", "split"} {
		tr, err := LoadBytes([]byte(equalStartTrace(order)))
		if err != nil {
			t.Fatalf("LoadBytes(%s): %v", order, err)
		}
		if roots := tr.Roots(); len(roots) != 1 || roots[0] != "aaaaaaaaaaaaaaaa" {
			t.Errorf("%s: Roots = %v, want [aaaaaaaaaaaaaaaa]", order, roots)
		}
		kids := tr.Children("aaaaaaaaaaaaaaaa")
		if len(kids) != 2 || kids[0] != wantKids[0] || kids[1] != wantKids[1] {
			t.Errorf("%s: Children = %v, want %v (spanId tiebreak)", order, kids, wantKids)
		}
		tc := tr.ToolCalls()
		if len(tc) != 2 || tc[0].SpanID != wantTools[0] || tc[1].SpanID != wantTools[1] {
			var got []string
			for _, s := range tc {
				got = append(got, s.SpanID)
			}
			t.Errorf("%s: ToolCalls = %v, want %v (spanId tiebreak)", order, got, wantTools)
		}
	}
}

// TestTree_DistinctStartOrderControl isolates the tie to equal starts: with
// distinct start times the two array orders already agree, so the fixture above
// is testing the tiebreak and not a general ordering change.
func TestTree_DistinctStartOrderControl(t *testing.T) {
	const bash = `{
	  "traceId": "00112233445566778899aabbccddeeff",
	  "spanId": "1111111111111111",
	  "parentSpanId": "aaaaaaaaaaaaaaaa",
	  "name": "execute_tool bash",
	  "startTimeUnixNano": "1785283200200000000",
	  "attributes": [
	    { "key": "gen_ai.operation.name", "value": { "stringValue": "execute_tool" } },
	    { "key": "gen_ai.tool.name", "value": { "stringValue": "bash" } }
	  ]
	}`
	const http = `{
	  "traceId": "00112233445566778899aabbccddeeff",
	  "spanId": "2222222222222222",
	  "parentSpanId": "aaaaaaaaaaaaaaaa",
	  "name": "execute_tool http",
	  "startTimeUnixNano": "1785283200300000000",
	  "attributes": [
	    { "key": "gen_ai.operation.name", "value": { "stringValue": "execute_tool" } },
	    { "key": "gen_ai.tool.name", "value": { "stringValue": "http" } }
	  ]
	}`
	const parent = `{
	  "traceId": "00112233445566778899aabbccddeeff",
	  "spanId": "aaaaaaaaaaaaaaaa",
	  "name": "agent.invoke",
	  "startTimeUnixNano": "1785283200000000000"
	}`
	for _, spans := range []string{parent + `,` + bash + `,` + http, parent + `,` + http + `,` + bash} {
		tr, err := LoadBytes([]byte(`{"resourceSpans":[{"scopeSpans":[{"spans":[` + spans + `]}]}]}`))
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		kids := tr.Children("aaaaaaaaaaaaaaaa")
		if len(kids) != 2 || kids[0] != "1111111111111111" || kids[1] != "2222222222222222" {
			t.Errorf("Children = %v, want bash then http by start time", kids)
		}
	}
}

// TestTree_EqualStartRootsOrderDeterministic covers the roots half of the tie
// rule: two root spans starting at the same nanosecond must come back in
// spanId order whichever order the export listed them in.
func TestTree_EqualStartRootsOrderDeterministic(t *testing.T) {
	root := func(id string) string {
		return `{
		  "traceId": "00112233445566778899aabbccddeeff",
		  "spanId": "` + id + `",
		  "name": "llm.chat",
		  "startTimeUnixNano": "1785283200200000000"
		}`
	}
	for _, order := range [][]string{{"bbbbbbbbbbbbbbbb", "aaaaaaaaaaaaaaaa"}, {"aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"}} {
		trace := `{"resourceSpans":[{"scopeSpans":[{"spans":[` + root(order[0]) + `,` + root(order[1]) + `]}]}]}`
		tr, err := LoadBytes([]byte(trace))
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		roots := tr.Roots()
		if len(roots) != 2 || roots[0] != "aaaaaaaaaaaaaaaa" || roots[1] != "bbbbbbbbbbbbbbbb" {
			t.Errorf("Roots = %v, want [aaaaaaaaaaaaaaaa bbbbbbbbbbbbbbbb] (spanId tiebreak)", roots)
		}
	}
}
