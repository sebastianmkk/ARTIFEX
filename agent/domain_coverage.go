package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/sebastianmkk/artifex/db"
	"github.com/sebastianmkk/artifex/locale"
)

const DefaultMaxCoverageIntentsPerRound = 6

type factCoverageItem struct {
	AssetID      json.RawMessage `json:"asset_id"`
	Domain       string          `json:"domain"`
	Status       string          `json:"status"`
	Outcome      string          `json:"outcome,omitempty"`
	Method       string          `json:"method,omitempty"`
	Reason       string          `json:"reason,omitempty"`
	AttemptCount int             `json:"attempt_count,omitempty"`
	BlockedUntil string          `json:"blocked_until,omitempty"`
	RetryAfter   string          `json:"retry_after,omitempty"`
}

type intentCoverageItem struct {
	AssetID json.RawMessage `json:"asset_id"`
	Domain  string          `json:"domain"`
}

// FactCoverageSchema returns the JSON schema for record_fact's optional coverage array.
func FactCoverageSchema(langs ...locale.Lang) map[string]any {
	lang := locale.First(langs)
	return map[string]any{
		"type":        "array",
		"description": locale.Text(lang, "Optional domain coverage claims backed by this fact. Each entry names asset_id, domain, status (covered|partial|not_applicable|blocked), outcome (finding|no_issue for covered), method, reason, attempt_count, and blocked_until or retry_after (for blocked)."),
		"items": obj(map[string]any{
			"asset_id":      idp(locale.Text(lang, "Target asset ID anchored in asset_ids")),
			"domain":        str(locale.Text(lang, "Coverage domain key: authentication|access_control|injection|xss|ssrf|file_deserialization|business_logic|exposure|service_surface")),
			"status":        str(locale.Text(lang, "Claim status: covered|partial|not_applicable|blocked")),
			"outcome":       str(locale.Text(lang, "Outcome for covered claims: finding|no_issue")),
			"method":        str(locale.Text(lang, "Concrete probe or testing method executed")),
			"reason":        str(locale.Text(lang, "Progress note for partial, rationale for not_applicable, or blocker cause for blocked")),
			"attempt_count": intp(locale.Text(lang, "Number of attempts executed for this pair")),
			"blocked_until": str(locale.Text(lang, "Retry timestamp (RFC3339) or duration (e.g. 30m) for blocked claims")),
			"retry_after":   str(locale.Text(lang, "Alias for blocked_until (RFC3339 timestamp, duration, or seconds)")),
		}, "asset_id", "domain", "status"),
	}
}

// IntentCoverageSchema returns the JSON schema for add_intent's optional coverage target array.
func IntentCoverageSchema(langs ...locale.Lang) map[string]any {
	lang := locale.First(langs)
	return map[string]any{
		"type":        "array",
		"description": locale.Text(lang, "Optional domain coverage targets for this intent (up to 3 {asset_id, domain} pairs). Target asset IDs are merged into asset_ids and reserved while the intent is open, running, or paused."),
		"items": obj(map[string]any{
			"asset_id": idp(locale.Text(lang, "In-scope target asset ID")),
			"domain":   str(locale.Text(lang, "Applicable coverage domain key")),
		}, "asset_id", "domain"),
	}
}

// CoveragePlanningBlock returns the code-owned planner coverage instructions.
func CoveragePlanningBlock(langs ...locale.Lang) string {
	lang := locale.First(langs)
	return locale.Text(lang, "\n\n**Coverage-driven planning**:\n"+
		"- Prefer untested or partial (asset, domain) pairs from graph_overview.coverage.domains.top_gaps and list_coverage_gaps over repeating already covered directions.\n"+
		"- Group up to 3 related gaps into one intent and pass the selected pairs in add_intent.coverage so reservations track in-flight work.\n"+
		"- Unscheduled gaps stay in the backlog for subsequent planning rounds; keep each round within the per-round intent budget.\n"+
		"- Record a covered claim only after the probe, concrete evidence, and method exist; keep partial pairs actionable until testing finishes.\n"+
		"- Track blocked pairs separately from untested pairs and retry blocked after its retry interval (blocked_until / retry_after) or once environment or authorization conditions change.\n"+
		"- Approve not_applicable proposals only with concrete evidence and a specific reason so the denominator reflects verified applicability.\n"+
		"- When top_gaps is empty, inspect in_flight, retry_blocked, and reason (such as no_unreserved_gaps) to distinguish reserved or blocked pairs from completed coverage.\n"+
		"- Treat coverage as a planning signal rather than proof of security; use prove_goal only when objective evidence satisfies the objective.")
}

// WorkerCoverageBlock returns the code-owned worker coverage instructions.
func WorkerCoverageBlock(langs ...locale.Lang) string {
	lang := locale.First(langs)
	return locale.Text(lang, "\n\n**Domain coverage recording**:\n"+
		"- Record coverage claims in record_fact for each domain actively tested against your assigned intent's targets.\n"+
		"- Record a covered claim only after the probe and concrete evidence exist, supplying the actual method/probe and observed outcome (finding or no_issue).\n"+
		"- For a negative result (outcome=no_issue), supply concrete evidence, the exact method/probe, and confidence=observed.\n"+
		"- Use status=partial with a progress reason while testing on a pair remains incomplete.\n"+
		"- Use status=not_applicable with concrete evidence and a reason when the domain applies elsewhere; worker proposals await planner or human approval.\n"+
		"- Use status=blocked with a concrete reason and blocked_until (or retry_after) when environment or authorization conditions pause testing.\n"+
		"- Scope worker claims to your assigned intent's coverage targets (or its authorized assets when untagged), and anchor each covered asset in asset_ids.")
}

func parseBlockedUntil(blockedUntil, retryAfter string) (*time.Time, error) {
	raw := strings.TrimSpace(blockedUntil)
	if raw == "" {
		raw = strings.TrimSpace(retryAfter)
	}
	if raw == "" {
		return nil, nil
	}
	if ts, err := time.Parse(time.RFC3339, raw); err == nil {
		u := ts.UTC()
		return &u, nil
	}
	if dur, err := time.ParseDuration(raw); err == nil && dur > 0 {
		u := time.Now().UTC().Add(dur)
		return &u, nil
	}
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil && secs > 0 {
		u := time.Now().UTC().Add(time.Duration(secs) * time.Second)
		return &u, nil
	}
	return nil, locale.Errorf("invalid blocked_until/retry_after value %q (use RFC3339 timestamp, positive duration like 30m, or positive seconds)", raw)
}

func (t *ToolSet) listCoverageGaps() actool.CoreTool {
	return readTool(
		"list_coverage_gaps",
		locale.Text(t.language, "List unreserved domain-coverage gaps (asset_id, domain) in deterministic priority order across this task and directly associated tasks. Optional filters: domain, type, limit (default 10, max 50), cursor, include_retry_blocked. Returns gaps, next_cursor, has_more, in_flight, retry_blocked, blocked, partial, untested, and reason."),
		obj(map[string]any{
			"domain":                str(locale.Text(t.language, "Optional domain filter: authentication|access_control|injection|xss|ssrf|file_deserialization|business_logic|exposure|service_surface")),
			"type":                  str(locale.Text(t.language, "Optional asset type filter: root_domain|subdomain|ip|app|service|endpoint")),
			"limit":                 intp(locale.Text(t.language, "Maximum gaps to return (default 10, max 50)")),
			"cursor":                str(locale.Text(t.language, "Optional keyset pagination cursor from previous next_cursor")),
			"include_retry_blocked": map[string]any{"type": "boolean", "description": locale.Text(t.language, "When true, also return retryable blocked pairs whose blocked_until has elapsed")},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "list_coverage_gaps unavailable: AssetStore is not initialized")), nil
			}
			if t.taskID <= 0 || t.ts == nil {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "list_coverage_gaps requires task context")), nil
			}
			if !t.DomainCoverageEnabled() {
				return jsonResult(map[string]any{
					"enabled": false,
					"gaps":    []any{},
					"reason":  "domain_coverage_disabled",
				})
			}
			var a struct {
				Domain              string `json:"domain"`
				Type                string `json:"type"`
				Limit               int    `json:"limit"`
				Cursor              string `json:"cursor"`
				IncludeRetryBlocked bool   `json:"include_retry_blocked"`
			}
			_ = json.Unmarshal(in, &a)
			page, err := t.as.ListPlannerCoverageGaps(t.taskID, db.CoverageGapFilter{
				Domain:              strings.TrimSpace(a.Domain),
				AssetType:           strings.TrimSpace(a.Type),
				Limit:               a.Limit,
				Cursor:              strings.TrimSpace(a.Cursor),
				IncludeRetryBlocked: a.IncludeRetryBlocked,
				UnreservedOnly:      true,
			})
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			return jsonResult(page)
		},
	)
}

// domainCoverageWorkflowTools enforces effective flag gating after ToolResolve:
// when domain coverage is off for this run, drop list_coverage_gaps and strip
// coverage parameters from record_fact and add_intent on a copy of their schemas.
func domainCoverageWorkflowTools(domainEnabled bool, tools []actool.CoreTool) []actool.CoreTool {
	if domainEnabled {
		return tools
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if tool.Name() == "list_coverage_gaps" {
			continue
		}
		if tool.Name() == "record_fact" || tool.Name() == "add_intent" {
			raw, _ := json.Marshal(tool.InputSchema())
			var schema map[string]any
			if json.Unmarshal(raw, &schema) == nil {
				stripCoverageParameter(schema)
				tool = DecorateTool(tool, tool.Description(), schema)
			}
		}
		out = append(out, tool)
	}
	return out
}

func stripCoverageParameter(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "coverage")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "coverage" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	for _, arrayKey := range []string{"facts", "intents"} {
		if arr, ok := props[arrayKey].(map[string]any); ok {
			if items, ok := arr["items"].(map[string]any); ok {
				stripCoverageParameter(items)
			}
		}
	}
}
