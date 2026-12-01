package taint

// ---------------------------------------------------------------------------
// Aggregator for reconstructing end-to-end taint provenance DAGs (t+, t~, t!)
// and Path A return values (g 4th field, r records) from VisibleV8 logs.
// ---------------------------------------------------------------------------

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/wspr-ncsu/visiblev8/post-processor/core"
)

// TaintNode represents a node in the taint provenance DAG:
// either a root source ('t+'), a multi-source merge ('t~'), or a bridged
// Blink transformer call (e.g. t!1180:c:%btoa:0:9 -> t+10:1180:api:%btoa).
type TaintNode struct {
	ID         int      `json:"id"`
	Kind       string   `json:"kind"` // "source_prop", "source_api", "merge", "transform_api"
	ScriptURL  string   `json:"script_url,omitempty"`
	ScriptID   int      `json:"script_id,omitempty"`
	CallSite   int      `json:"call_site,omitempty"`
	SourceAPI  string   `json:"source_api,omitempty"`
	Value      string   `json:"value,omitempty"`
	Parents    []int    `json:"parents,omitempty"`
	Origin     string   `json:"origin,omitempty"`
}

// TaintFlow represents an end-to-end exfiltration or sink flow from one or more
// root browser sources to a sink (API call or host property setter).
type TaintFlow struct {
	Origin        string      `json:"origin"`
	ScriptURL     string      `json:"script_url"`
	ScriptID      int         `json:"script_id"`
	ScriptHash    string      `json:"script_hash"`
	SinkCallSite  int         `json:"sink_call_site"`
	SinkKind      string      `json:"sink_kind"` // "call" or "set"
	SinkTarget    string      `json:"sink_target"`
	SinkArgIndex  int         `json:"sink_arg_index,omitempty"`
	SinkValue     string      `json:"sink_value,omitempty"`
	TaintID       int         `json:"taint_id"`
	RootSources   []string    `json:"root_sources"`
	TransformPath []string    `json:"transform_path,omitempty"`
}

type callSiteKey struct {
	scriptID int
	offset   int
}

type TaintAggregator struct {
	nodes map[int]*TaintNode
	flows []TaintFlow

	// Track most recent 'g', 'r', 'c', 's' values at (scriptID, offset) to enrich
	// t+ sources and t! sinks with exact Path A values.
	lastGetVal  map[callSiteKey]string
	lastRetVal  map[callSiteKey]string
	lastCallArg map[callSiteKey][]string
	lastSetVal  map[callSiteKey]string

	// Track t! sink taint IDs on API calls at (scriptID, offset) so that if the
	// very same call_site emits a t+...:api:%btoa return source, we bridge the
	// DAG edge (input_tid -> output_tid) automatically!
	callSiteSinkTaints map[callSiteKey][]int
}

func NewTaintAggregator() (core.Aggregator, error) {
	return &TaintAggregator{
		nodes:              make(map[int]*TaintNode),
		flows:              make([]TaintFlow, 0),
		lastGetVal:         make(map[callSiteKey]string),
		lastRetVal:         make(map[callSiteKey]string),
		lastCallArg:        make(map[callSiteKey][]string),
		lastSetVal:         make(map[callSiteKey]string),
		callSiteSinkTaints: make(map[callSiteKey][]int),
	}, nil
}

func cleanReceiver(raw string) string {
	r, _ := core.StripCurlies(raw)
	if strings.Contains(r, ",") {
		parts := strings.SplitN(r, ",", 2)
		return parts[1]
	}
	return r
}

func cleanMember(raw string) string {
	m, _ := core.StripQuotes(raw)
	return strings.TrimPrefix(m, "%")
}

func truncateVal(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "...(truncated)"
}

func (agg *TaintAggregator) IngestRecord(ctx *core.ExecutionContext, lineNumber int, op byte, fields []string) error {
	if ctx.Script == nil || ctx.Script.VisibleV8 {
		return nil
	}

	originStr := ""
	if ctx.Origin != nil {
		originStr = ctx.Origin.Origin
	}
	sid := ctx.Script.ID

	switch op {
	case 'g':
		// Path A 4-field get: g<site>:<obj>:<prop>:<value>
		if len(fields) >= 4 {
			if offset, err := strconv.Atoi(fields[0]); err == nil {
				val, _ := core.StripQuotes(fields[3])
				agg.lastGetVal[callSiteKey{sid, offset}] = val
			}
		}
	case 'r':
		// Path A API return: r<site>:<func>:<value>
		if len(fields) >= 3 {
			if offset, err := strconv.Atoi(fields[0]); err == nil {
				val, _ := core.StripQuotes(fields[2])
				agg.lastRetVal[callSiteKey{sid, offset}] = val
			}
		}
	case 'c':
		// API call: c<site>:<func>:<rcvr>:<arg0>:<arg1>...
		if len(fields) >= 3 {
			if offset, err := strconv.Atoi(fields[0]); err == nil {
				args := make([]string, 0, len(fields)-3)
				for _, a := range fields[3:] {
					v, _ := core.StripQuotes(a)
					args = append(args, v)
				}
				agg.lastCallArg[callSiteKey{sid, offset}] = args
			}
		}
	case 's':
		// Property set: s<site>:<obj>:<prop>:<value>
		if len(fields) >= 4 {
			if offset, err := strconv.Atoi(fields[0]); err == nil {
				val, _ := core.StripQuotes(fields[3])
				agg.lastSetVal[callSiteKey{sid, offset}] = val
			}
		}
	case 't':
		if len(fields) == 0 || len(fields[0]) < 2 {
			return nil
		}
		subOp := fields[0][0]
		firstNum, err := strconv.Atoi(fields[0][1:])
		if err != nil {
			return nil
		}

		switch subOp {
		case '+':
			// Source declaration:
			//   t+<tid>:<site>:<obj>:<prop>
			//   t+<tid>:<site>:api:<func>
			if len(fields) < 4 {
				return nil
			}
			tid := firstNum
			callSite, _ := strconv.Atoi(fields[1])
			key := callSiteKey{sid, callSite}

			node := &TaintNode{
				ID:        tid,
				ScriptURL: ctx.Script.URL,
				ScriptID:  sid,
				CallSite:  callSite,
				Origin:    originStr,
			}

			if fields[2] == "api" {
				fn := cleanMember(fields[3])
				node.SourceAPI = fn
				node.Value = truncateVal(agg.lastRetVal[key], 160)
				// Check if this API call received tainted input at the same call site
				// (e.g., Blink transformer like btoa(tainted) -> encoded).
				if parentTids, ok := agg.callSiteSinkTaints[key]; ok && len(parentTids) > 0 {
					node.Kind = "transform_api"
					node.Parents = append([]int(nil), parentTids...)
				} else {
					node.Kind = "source_api"
				}
			} else {
				rcvr := cleanReceiver(fields[2])
				prop := cleanMember(fields[3])
				node.Kind = "source_prop"
				node.SourceAPI = fmt.Sprintf("%s.%s", rcvr, prop)
				node.Value = truncateVal(agg.lastGetVal[key], 160)
			}
			agg.nodes[tid] = node

		case '~':
			// Multi-source DAG merge: t~<merged_tid>:<lhs_tid>:<rhs_tid>
			if len(fields) < 3 {
				return nil
			}
			mergedID := firstNum
			lhsID, err1 := strconv.Atoi(fields[1])
			rhsID, err2 := strconv.Atoi(fields[2])
			if err1 == nil && err2 == nil {
				agg.nodes[mergedID] = &TaintNode{
					ID:        mergedID,
					Kind:      "merge",
					ScriptURL: ctx.Script.URL,
					ScriptID:  sid,
					Parents:   []int{lhsID, rhsID},
					Origin:    originStr,
				}
			}

		case '!':
			// Taint sink:
			//   t!<site>:c:<func>:<arg_idx>:<tid>
			//   t!<site>:s:<obj>:<prop>:<tid>
			if len(fields) < 5 {
				return nil
			}
			callSite := firstNum
			sinkType := fields[1]
			tid, err := strconv.Atoi(fields[4])
			if err != nil {
				return nil
			}
			key := callSiteKey{sid, callSite}

			flow := TaintFlow{
				Origin:       originStr,
				ScriptURL:    ctx.Script.URL,
				ScriptID:     sid,
				ScriptHash:   hex.EncodeToString(ctx.Script.CodeHash.SHA2[:]),
				SinkCallSite: callSite,
				TaintID:      tid,
			}

			if sinkType == "c" {
				flow.SinkKind = "call"
				flow.SinkTarget = cleanMember(fields[2])
				argIdx, _ := strconv.Atoi(fields[3])
				flow.SinkArgIndex = argIdx
				if args, ok := agg.lastCallArg[key]; ok && argIdx >= 0 && argIdx < len(args) {
					flow.SinkValue = truncateVal(args[argIdx], 200)
				}
				agg.callSiteSinkTaints[key] = append(agg.callSiteSinkTaints[key], tid)
			} else if sinkType == "s" {
				flow.SinkKind = "set"
				rcvr := cleanReceiver(fields[2])
				prop := cleanMember(fields[3])
				flow.SinkTarget = fmt.Sprintf("%s.%s", rcvr, prop)
				flow.SinkValue = truncateVal(agg.lastSetVal[key], 200)
			}

			agg.flows = append(agg.flows, flow)
		}
	}

	return nil
}

// resolveLineage walks the taint DAG backwards from tid to collect all root
// browser sources and any intermediate API transformers (like btoa).
func (agg *TaintAggregator) resolveLineage(tid int) ([]string, []string) {
	visited := make(map[int]bool)
	rootSet := make(map[string]bool)
	transformSet := make(map[string]bool)

	var dfs func(id int)
	dfs = func(id int) {
		if visited[id] {
			return
		}
		visited[id] = true
		node, ok := agg.nodes[id]
		if !ok {
			rootSet[fmt.Sprintf("unknown_taint_%d", id)] = true
			return
		}
		switch node.Kind {
		case "source_prop", "source_api":
			rootSet[node.SourceAPI] = true
		case "transform_api":
			transformSet[node.SourceAPI] = true
			for _, p := range node.Parents {
				dfs(p)
			}
		case "merge":
			for _, p := range node.Parents {
				dfs(p)
			}
		}
	}

	dfs(tid)

	roots := make([]string, 0, len(rootSet))
	for r := range rootSet {
		roots = append(roots, r)
	}
	sort.Strings(roots)

	transforms := make([]string, 0, len(transformSet))
	for tr := range transformSet {
		transforms = append(transforms, tr)
	}
	sort.Strings(transforms)
	return roots, transforms
}

func (agg *TaintAggregator) DumpToStream(ctx *core.AggregationContext, stream io.Writer) error {
	jstream := json.NewEncoder(stream)
	jstream.SetIndent("", "  ")

	for i := range agg.flows {
		roots, transforms := agg.resolveLineage(agg.flows[i].TaintID)
		agg.flows[i].RootSources = roots
		agg.flows[i].TransformPath = transforms
	}

	// Sort node IDs deterministically
	nodeIDs := make([]int, 0, len(agg.nodes))
	for id := range agg.nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Ints(nodeIDs)
	orderedNodes := make([]*TaintNode, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		orderedNodes = append(orderedNodes, agg.nodes[id])
	}

	return jstream.Encode(core.JSONArray{"taint_report", core.JSONObject{
		"summary": core.JSONObject{
			"total_taint_nodes": len(orderedNodes),
			"total_sink_flows":  len(agg.flows),
		},
		"flows": agg.flows,
		"dag":   orderedNodes,
	}})
}

func (agg *TaintAggregator) DumpToPostgresql(ctx *core.AggregationContext, sqlDb *sql.DB) error {
	return core.ErrNotImplemented
}
