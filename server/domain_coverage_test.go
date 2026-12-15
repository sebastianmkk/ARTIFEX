package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/golang-jwt/jwt/v5"
	"github.com/sebastianmkk/artifex/agent"
	"github.com/sebastianmkk/artifex/db"
)

func TestDomainCoverageToolSchemaMigrationPreservesCustomizations(t *testing.T) {
	s := keyTestServer(t)
	pg := s.m.pg

	// Seed prompts and tools, then simulate an existing upgraded database with customized prompts,
	// customized tool bindings/enabled state, and pre-coverage record_fact / add_intent schemas.
	seedPrompts(pg)
	wireTools(pg, nil)

	planner, err := pg.GetAgentByKey("planner")
	if err != nil || planner == nil {
		t.Fatalf("planner agent missing: %v", err)
	}
	const customPrompt = "CUSTOM OPERATOR PLANNER PROMPT {{.Goal}}"
	if _, err := pg.SavePrompt(planner.ID, customPrompt, "operator edit", "admin"); err != nil {
		t.Fatal(err)
	}

	legacyFactSchema := `{"type":"object","properties":{"summary":{"type":"string","description":"CUSTOM SUMMARY DESC"},"facts":{"type":"array","items":{"type":"object"}}}}`
	legacyIntentSchema := `{"type":"object","properties":{"summary":{"type":"string","description":"CUSTOM INTENT DESC"},"intents":{"type":"array","items":{"type":"object"}}}}`
	if _, err := pg.Exec(`UPDATE tools SET description='CUSTOM FACT TOOL DESC', schema=$1::jsonb, agents='["worker","custom_agent"]'::jsonb, enabled=false WHERE key='record_fact'`, legacyFactSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`UPDATE tools SET description='CUSTOM INTENT TOOL DESC', schema=$1::jsonb, agents='["planner"]'::jsonb WHERE key='add_intent'`, legacyIntentSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM tools WHERE key IN ('list_coverage_gaps','approve_coverage_claim')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM settings WHERE key IN ('domain_coverage_tools_v1','domain_coverage_tools_v2')`); err != nil {
		t.Fatal(err)
	}

	s.seedDomainCoverageTools()

	// Custom prompt must remain untouched!
	gotPrompt, err := pg.CurrentPrompt(planner.ID)
	if err != nil || gotPrompt != customPrompt {
		t.Fatalf("custom planner prompt was overwritten: got=%q err=%v", gotPrompt, err)
	}

	// record_fact must keep custom description, custom summary desc, custom agents, enabled=false, AND gain coverage!
	factTool, err := pg.GetTool("record_fact")
	if err != nil || factTool == nil {
		t.Fatalf("record_fact missing: %v", err)
	}
	if factTool.Description != "CUSTOM FACT TOOL DESC" || factTool.Enabled {
		t.Fatalf("record_fact metadata overwritten: desc=%q enabled=%v", factTool.Description, factTool.Enabled)
	}
	if strings.Join(factTool.Agents, ",") != "worker,custom_agent" {
		t.Fatalf("record_fact agents overwritten: %v", factTool.Agents)
	}
	var fSchema map[string]any
	_ = json.Unmarshal(factTool.Schema, &fSchema)
	fProps := fSchema["properties"].(map[string]any)
	if _, ok := fProps["coverage"]; !ok {
		t.Fatal("record_fact schema missing migrated top-level coverage property")
	}
	if fProps["summary"].(map[string]any)["description"] != "CUSTOM SUMMARY DESC" {
		t.Fatal("record_fact custom summary description was overwritten")
	}
	if _, ok := fProps["facts"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["coverage"]; !ok {
		t.Fatal("record_fact.facts.items missing migrated coverage property")
	}

	// add_intent must gain coverage while keeping custom description and bindings.
	intentTool, _ := pg.GetTool("add_intent")
	if intentTool == nil || intentTool.Description != "CUSTOM INTENT TOOL DESC" {
		t.Fatalf("add_intent metadata overwritten: %+v", intentTool)
	}
	var iSchema map[string]any
	_ = json.Unmarshal(intentTool.Schema, &iSchema)
	if _, ok := iSchema["properties"].(map[string]any)["coverage"]; !ok {
		t.Fatal("add_intent missing migrated coverage property")
	}

	// list_coverage_gaps and approve_coverage_claim must now be seeded and bound to planner/mainagent (never worker).
	gapTool, _ := pg.GetTool("list_coverage_gaps")
	if gapTool == nil || !gapTool.Enabled || !contains(gapTool.Agents, "planner") {
		t.Fatalf("list_coverage_gaps not properly seeded: %+v", gapTool)
	}
	apprTool, _ := pg.GetTool("approve_coverage_claim")
	if apprTool == nil || !apprTool.Enabled || !contains(apprTool.Agents, "planner") || !contains(apprTool.Agents, "mainagent") || contains(apprTool.Agents, "worker") {
		t.Fatalf("approve_coverage_claim not properly seeded: %+v", apprTool)
	}

	// Simulate an already-v1-upgraded DB getting v2 upgrade for approve_coverage_claim.
	if _, err := pg.Exec(`DELETE FROM tools WHERE key='approve_coverage_claim'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM settings WHERE key='domain_coverage_tools_v2'`); err != nil {
		t.Fatal(err)
	}
	s.seedDomainCoverageTools()
	apprToolV2, _ := pg.GetTool("approve_coverage_claim")
	if apprToolV2 == nil || !contains(apprToolV2.Agents, "planner") {
		t.Fatalf("v2 migration failed to seed approve_coverage_claim on v1 DB: %+v", apprToolV2)
	}

	// v3 migration updates the legacy spawn_task default description while preserving custom prose.
	spawnTool := s.toolSpawnTask()
	spawnSeedSchema, err := json.Marshal(spawnTool.InputSchema())
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SeedTool(spawnTool.Name(), spawnTool.Description(), spawnSeedSchema, json.RawMessage(`["mainagent"]`)); err != nil {
		t.Fatalf("seed spawn_task: %v", err)
	}
	spawnRow, err := pg.GetTool("spawn_task")
	if err != nil || spawnRow == nil {
		t.Fatalf("spawn_task missing: %v", err)
	}
	var spawnSchema map[string]any
	if err := json.Unmarshal(spawnRow.Schema, &spawnSchema); err != nil {
		t.Fatalf("spawn_task schema: %v", err)
	}
	spawnProps, _ := spawnSchema["properties"].(map[string]any)
	domainProp, _ := spawnProps["domain_coverage_enabled"].(map[string]any)
	if domainProp == nil {
		t.Fatal("spawn_task missing domain_coverage_enabled property")
	}
	setSpawnDomainDesc := func(desc string) {
		t.Helper()
		domainProp["description"] = desc
		raw, err := json.Marshal(spawnSchema)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pg.Exec(`UPDATE tools SET schema=$1::jsonb WHERE key='spawn_task'`, string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	spawnDomainDesc := func() string {
		t.Helper()
		row, err := pg.GetTool("spawn_task")
		if err != nil || row == nil {
			t.Fatalf("load spawn_task: %v", err)
		}
		var schema map[string]any
		if err := json.Unmarshal(row.Schema, &schema); err != nil {
			t.Fatal(err)
		}
		prop, _ := schema["properties"].(map[string]any)["domain_coverage_enabled"].(map[string]any)
		desc, _ := prop["description"].(string)
		return desc
	}
	const legacySpawnDomainDesc = "Optional: enable domain-level (asset x domain) coverage tracking for the child task. Default false."
	const newSpawnDomainDesc = "Optional: enable domain-level (asset x domain) coverage tracking for the child task. Default true; set false to disable."
	setSpawnDomainDesc(legacySpawnDomainDesc)
	if _, err := pg.Exec(`DELETE FROM settings WHERE key='domain_coverage_tools_v3'`); err != nil {
		t.Fatal(err)
	}
	s.seedDomainCoverageTools()
	if got := spawnDomainDesc(); got != newSpawnDomainDesc {
		t.Fatalf("v3 migration did not update legacy spawn_task description: %q", got)
	}
	const customSpawnDomainDesc = "CUSTOM DOMAIN COVERAGE DEFAULT DESC"
	setSpawnDomainDesc(customSpawnDomainDesc)
	if _, err := pg.Exec(`DELETE FROM settings WHERE key='domain_coverage_tools_v3'`); err != nil {
		t.Fatal(err)
	}
	s.seedDomainCoverageTools()
	if got := spawnDomainDesc(); got != customSpawnDomainDesc {
		t.Fatalf("v3 migration overwrote custom spawn_task description: %q", got)
	}

	// Runtime ToolResolve + AugmentTools with DomainCoverageEnabled=false strips coverage, list_coverage_gaps, and approve_coverage_claim.
	ts := agent.NewToolSet(nil, "planner")
	base := []actool.CoreTool{ts.AddHintTool(), ts.GraphOverviewTool()}
	_ = base
	offCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{DomainCoverageEnabled: false})
	offTools, _, cleanup := agent.AugmentTools(offCtx, "planner", ts.PlannerTools())
	defer cleanup()
	for _, tl := range offTools {
		if tl.Name() == "list_coverage_gaps" || tl.Name() == "approve_coverage_claim" {
			t.Fatalf("flag-off planner must not receive %s", tl.Name())
		}
		if tl.Name() == "add_intent" {
			if _, ok := tl.InputSchema()["properties"].(map[string]any)["coverage"]; ok {
				t.Fatal("flag-off planner must not receive add_intent.coverage")
			}
		}
	}
}

func TestDomainCoverageAPIFlagCombinationsPaginationAndAuth(t *testing.T) {
	s := keyTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.ctx = ctx
	h := s.Handler()
	jwtToken := mintTestAdminJWT(t, s.jwtKey)

	// 1. Contradictory config (coverage_enabled=false, domain_coverage_enabled=true) rejected with 400 on REST create!
	w := keyRequest(t, h, "POST", "/api/tasks", jwtToken, `{"name":"bad-combo","description":"d","goal":"g","coverage_enabled":false,"domain_coverage_enabled":true}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for contradictory flags on createTask, got %d: %s", w.Code, w.Body.String())
	}

	// 2. All 3 valid flag combinations on REST create: (false,false), (true,false), (true,true).
	createAndPause := func(name string, cov, dom bool) TaskDTO {
		body := fmt.Sprintf(`{"name":%q,"description":"desc %s","goal":"goal %s","coverage_enabled":%v,"domain_coverage_enabled":%v}`, name, name, name, cov, dom)
		rec := keyRequest(t, h, "POST", "/api/tasks", jwtToken, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s got %d: %s", name, rec.Code, rec.Body.String())
		}
		var dto TaskDTO
		_ = json.Unmarshal(rec.Body.Bytes(), &dto)
		if dto.CoverageEnabled != cov || dto.DomainCoverageEnabled != dom {
			t.Fatalf("task %s flags mismatch: got (%v,%v) want (%v,%v)", name, dto.CoverageEnabled, dto.DomainCoverageEnabled, cov, dom)
		}
		return dto
	}

	tFF := createAndPause("flag-ff", false, false)
	tTF := createAndPause("flag-tf", true, false)
	tTT := createAndPause("flag-tt", true, true)

	// Contradictory runtime PATCH on tFF (coverage_enabled=false -> domain_coverage_enabled=true) returns 400!
	w = keyRequest(t, h, "PATCH", "/api/tasks/"+tFF.ID, jwtToken, `{"domain_coverage_enabled":true}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 enabling domain coverage when coverage_enabled=false, got %d: %s", w.Code, w.Body.String())
	}

	// Seed scoped endpoints on tTF and tTT.
	suffix := fmt.Sprintf("srv-%d.test", time.Now().UnixNano())
	as := s.m.Assets()
	tidTT, _ := strconv.ParseInt(tTT.ID, 10, 64)
	tidTF, _ := strconv.ParseInt(tTF.ID, 10, 64)
	if _, err := as.AddAgentScope(tidTT, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(tidTF, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	var epIDs []int64
	for i := 0; i < 4; i++ {
		var id int64
		if err := s.m.pg.QueryRow(`INSERT INTO assets(type, domain, root_domain, url, method) VALUES ('endpoint', $1, $1, $2, 'GET') RETURNING id`,
			suffix, fmt.Sprintf("https://%s/ep/%d", suffix, i)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		epIDs = append(epIDs, id)
	}

	// tFF and tTF must NOT return domain_coverage on /coverage and must return enabled:false on /coverage/gaps & /coverage/claims.
	for _, disabledID := range []string{tFF.ID, tTF.ID} {
		rec := keyRequest(t, h, "GET", "/api/tasks/"+disabledID+"/coverage", jwtToken, "")
		if rec.Code != 200 || strings.Contains(rec.Body.String(), `"domain_coverage"`) {
			t.Fatalf("disabled task %s leaked domain_coverage: code=%d body=%s", disabledID, rec.Code, rec.Body.String())
		}
		grec := keyRequest(t, h, "GET", "/api/tasks/"+disabledID+"/coverage/gaps", jwtToken, "")
		if grec.Code != 200 || !strings.Contains(grec.Body.String(), `"enabled":false`) {
			t.Fatalf("disabled task %s /coverage/gaps unexpected: code=%d body=%s", disabledID, grec.Code, grec.Body.String())
		}
		crec := keyRequest(t, h, "GET", "/api/tasks/"+disabledID+"/coverage/claims", jwtToken, "")
		if crec.Code != 200 || !strings.Contains(crec.Body.String(), `"enabled":false`) {
			t.Fatalf("disabled task %s /coverage/claims unexpected: code=%d body=%s", disabledID, crec.Code, crec.Body.String())
		}
	}

	// Add 1 covered claim + 1 active reservation on tTT.
	taskTT, _ := s.m.Task(tTT.ID)
	intentID, err := taskTT.Store.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: tidTT, ExplorationID: taskTT.ExpID, Summary: "check ep0",
		CoverageTargets: []db.CoverageTarget{{AssetID: epIDs[0], Domain: "authentication"}, {AssetID: epIDs[0], Domain: "xss"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := taskTT.Store.RecordFactWithCoverage(db.RecordFactWithCoverageInput{
		TaskID: tidTT, ExplorationID: taskTT.ExpID, IntentID: intentID, OwnerNodeID: intentID,
		Role: db.CoverageSourceWorker, Worker: "w1",
		Summary: "auth checked", Evidence: "GET /ep/0 -> 401", Confidence: "observed", AssetIDs: []int64{epIDs[0]},
		Claims: []db.FactCoverageClaimInput{{AssetID: epIDs[0], Domain: "authentication", Status: db.CoverageStatusCovered, Outcome: db.CoverageOutcomeNoIssue, Method: "GET /ep/0 unauthenticated probe"}},
	}); err != nil {
		t.Fatal(err)
	}

	// /coverage on tTT includes domain_coverage with applicable=32 (4 endpoints * 8), covered=1, untested=31, in_flight=1 (xss still reserved!).
	rec := keyRequest(t, h, "GET", "/api/tasks/"+tTT.ID+"/coverage", jwtToken, "")
	if rec.Code != 200 {
		t.Fatalf("/coverage got %d: %s", rec.Code, rec.Body.String())
	}
	var covResp db.Coverage
	if err := json.Unmarshal(rec.Body.Bytes(), &covResp); err != nil {
		t.Fatal(err)
	}
	if covResp.DomainCoverage == nil || covResp.DomainCoverage.Applicable != 32 || covResp.DomainCoverage.Covered != 1 || covResp.DomainCoverage.Untested != 31 || covResp.DomainCoverage.InFlight != 1 {
		t.Fatalf("unexpected domain_coverage: %+v", covResp.DomainCoverage)
	}

	// Invalid filters return 400; page_size=999 is hard-capped to 100!
	for _, badQuery := range []string{
		"?domain=bogus",
		"?type=unknown_type",
		"?status=made_up",
		"?page=0",
		"?page=999999",
		"?page_size=0",
		"?cursor=bad",
	} {
		w := keyRequest(t, h, "GET", "/api/tasks/"+tTT.ID+"/coverage/gaps"+badQuery, jwtToken, "")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d: %s", badQuery, w.Code, w.Body.String())
		}
	}
	capRec := keyRequest(t, h, "GET", "/api/tasks/"+tTT.ID+"/coverage/gaps?page_size=999", jwtToken, "")
	if capRec.Code != 200 {
		t.Fatalf("capped page_size failed: %d %s", capRec.Code, capRec.Body.String())
	}
	var capPage db.CoverageGapPage
	_ = json.Unmarshal(capRec.Body.Bytes(), &capPage)
	if capPage.PageSize != db.MaxAPICoveragePageSize {
		t.Fatalf("page_size=%d, want hard cap %d", capPage.PageSize, db.MaxAPICoveragePageSize)
	}

	// Keyset pagination stays stable even when a new claim arrives between page 1 and page 2!
	p1Rec := keyRequest(t, h, "GET", "/api/tasks/"+tTT.ID+"/coverage/gaps?page_size=5", jwtToken, "")
	var p1 db.CoverageGapPage
	_ = json.Unmarshal(p1Rec.Body.Bytes(), &p1)
	if len(p1.Gaps) != 5 || p1.NextCursor == "" || !p1.HasMore {
		t.Fatalf("unexpected keyset page 1: %+v", p1)
	}
	// Mark page 1's first gap covered while paginating -> page 2 via cursor must not skip or repeat!
	p1First := p1.Gaps[0]
	factNode, _ := taskTT.Store.AddNode(db.KindFact, map[string]any{"summary": "mid-page", "evidence": "ev", "confidence": "observed"}, 5, "confirmed", "planner", []int64{p1First.AssetID})
	if _, err := as.UpsertCoverageClaim(db.CoverageClaimInput{
		TaskID: tidTT, AssetID: p1First.AssetID, Domain: p1First.Domain, Status: db.CoverageStatusCovered,
		Outcome: db.CoverageOutcomeNoIssue, EvidenceNodeID: &factNode, Method: "mid-page probe check",
		Source: db.CoverageSourcePlanner, EvidenceText: "ev", Confidence: "observed",
	}); err != nil {
		t.Fatal(err)
	}
	p2Rec := keyRequest(t, h, "GET", "/api/tasks/"+tTT.ID+"/coverage/gaps?page_size=5&cursor="+p1.NextCursor, jwtToken, "")
	var p2 db.CoverageGapPage
	_ = json.Unmarshal(p2Rec.Body.Bytes(), &p2)
	if len(p2.Gaps) != 5 {
		t.Fatalf("keyset page 2 len=%d, want 5", len(p2.Gaps))
	}
	seenP1 := map[string]bool{}
	for _, g := range p1.Gaps {
		seenP1[fmt.Sprintf("%d:%s", g.AssetID, g.Domain)] = true
	}
	for _, g := range p2.Gaps {
		if seenP1[fmt.Sprintf("%d:%s", g.AssetID, g.Domain)] {
			t.Fatalf("keyset page 2 repeated page 1 pair %+v", g)
		}
	}

	// Claims endpoint exposes evidence, method, source, intent, and approval_state!
	clRec := keyRequest(t, h, "GET", "/api/tasks/"+tTT.ID+"/coverage/claims", jwtToken, "")
	if clRec.Code != 200 {
		t.Fatalf("/coverage/claims got %d: %s", clRec.Code, clRec.Body.String())
	}
	var clPage db.CoverageClaimPage
	_ = json.Unmarshal(clRec.Body.Bytes(), &clPage)
	if clPage.Total != 2 || len(clPage.Claims) != 2 || clPage.Claims[0].EvidenceNodeID == nil || clPage.Claims[0].Method == "" {
		t.Fatalf("unexpected claims page: %+v", clPage)
	}

	// Disable via PATCH preserves claims; re-enable restores full visibility!
	w = keyRequest(t, h, "PATCH", "/api/tasks/"+tTT.ID, jwtToken, `{"domain_coverage_enabled":false}`)
	if w.Code != 200 {
		t.Fatalf("disable PATCH failed: %d %s", w.Code, w.Body.String())
	}
	recOff := keyRequest(t, h, "GET", "/api/tasks/"+tTT.ID+"/coverage/claims", jwtToken, "")
	if !strings.Contains(recOff.Body.String(), `"enabled":false`) {
		t.Fatalf("expected disabled after PATCH off: %s", recOff.Body.String())
	}
	w = keyRequest(t, h, "PATCH", "/api/tasks/"+tTT.ID, jwtToken, `{"domain_coverage_enabled":true}`)
	if w.Code != 200 {
		t.Fatalf("re-enable PATCH failed: %d %s", w.Code, w.Body.String())
	}
	recBack := keyRequest(t, h, "GET", "/api/tasks/"+tTT.ID+"/coverage/claims", jwtToken, "")
	var backPage db.CoverageClaimPage
	_ = json.Unmarshal(recBack.Body.Bytes(), &backPage)
	if !backPage.Enabled || backPage.Total != 2 {
		t.Fatalf("claims were not preserved across disable/re-enable: %+v", backPage)
	}

	// Integration API + idempotent replay + API key scope (mcp:read allowed, tasks:read denied) + spawn_task!
	mcpKey := createTestAPIKey(t, h, jwtToken, "mcp-reader", []string{scopeMCPRead, scopeMCPWrite, scopeTasksWrite})
	tasksReadKey := createTestAPIKey(t, h, jwtToken, "tasks-reader", []string{scopeTasksRead})

	// Integration contradictory flags rejected with 400.
	w = keyRequest(t, h, "POST", "/api/tasks", mcpKey, `{"name":"int-bad","description":"d","goal":"g","external_request_id":"req-bad-1","scope":{"targets":[{"kind":"hostname","value":"ex.test"}]},"coverage_enabled":false,"domain_coverage_enabled":true}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on integration contradictory flags, got %d: %s", w.Code, w.Body.String())
	}

	// Integration valid create + idempotent replay!
	intBody := `{"name":"int-good","description":"d","goal":"g","external_request_id":"req-dc-1","scope":{"targets":[{"kind":"hostname","value":"ex.test"}]},"coverage_enabled":true,"domain_coverage_enabled":true}`
	w1 := keyRequest(t, h, "POST", "/api/tasks", mcpKey, intBody)
	if w1.Code != http.StatusCreated {
		t.Fatalf("integration create got %d: %s", w1.Code, w1.Body.String())
	}
	w2 := keyRequest(t, h, "POST", "/api/tasks", mcpKey, intBody)
	if w2.Code != http.StatusOK || w2.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("integration replay got %d header=%q body=%s", w2.Code, w2.Header().Get("Idempotency-Replayed"), w2.Body.String())
	}
	var intDTO TaskDTO
	_ = json.Unmarshal(w1.Body.Bytes(), &intDTO)
	if !intDTO.DomainCoverageEnabled {
		t.Fatalf("integration task missing domain_coverage_enabled=true: %+v", intDTO)
	}

	// API key route scopes: mcp:read allowed on /coverage/gaps & /coverage/claims; tasks:read denied (403).
	if r := keyRequest(t, h, "GET", "/api/tasks/"+tTT.ID+"/coverage/gaps", mcpKey, ""); r.Code != 200 {
		t.Fatalf("mcp:read should access /coverage/gaps, got %d: %s", r.Code, r.Body.String())
	}
	if r := keyRequest(t, h, "GET", "/api/tasks/"+tTT.ID+"/coverage/claims", mcpKey, ""); r.Code != 200 {
		t.Fatalf("mcp:read should access /coverage/claims, got %d: %s", r.Code, r.Body.String())
	}
	if r := keyRequest(t, h, "GET", "/api/tasks/"+tTT.ID+"/coverage/gaps", tasksReadKey, ""); r.Code != http.StatusForbidden {
		t.Fatalf("tasks:read should get 403 on /coverage/gaps, got %d", r.Code)
	}

	// spawn_task tool respects domain_coverage_enabled and rejects contradictory flags.
	spawnTool := s.toolSpawnTask()
	badSpawn, err := spawnTool.Call(context.Background(), json.RawMessage(`{"description":"sp","goal":"g","coverage_enabled":false,"domain_coverage_enabled":true}`), nil)
	if err != nil || !badSpawn.IsError {
		t.Fatalf("spawn_task contradictory flags should error: err=%v res=%s", err, badSpawn.Flatten())
	}
	goodSpawn, err := spawnTool.Call(context.Background(), json.RawMessage(`{"description":"sp-ok","goal":"g","coverage_enabled":true,"domain_coverage_enabled":true}`), nil)
	if err != nil || goodSpawn.IsError {
		t.Fatalf("spawn_task valid failed: err=%v res=%s", err, goodSpawn.Flatten())
	}
	var spawnedID string
	fmt.Sscanf(goodSpawn.Flatten(), "task created: %s", &spawnedID)
	spawnedTask, ok := s.m.Task(spawnedID)
	if !ok || !spawnedTask.EffectiveDomainCoverage() {
		t.Fatalf("spawned task missing EffectiveDomainCoverage: ok=%v task=%+v", ok, spawnedTask)
	}
}

func mintTestAdminJWT(t *testing.T, key []byte) string {
	t.Helper()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "ARTIFEX",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}).SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func createTestAPIKey(t *testing.T, h http.Handler, adminJWT, name string, scopes []string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"name": name, "scopes": scopes})
	rec := keyRequest(t, h, "POST", "/api/api-keys", adminJWT, string(body))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create API key %s got %d: %s", name, rec.Code, rec.Body.String())
	}
	var out struct {
		Key string `json:"key"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out.Key
}

func TestDomainCoverageApproveClaimAPIAuthAndValidation(t *testing.T) {
	s := keyTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.ctx = ctx
	h := s.Handler()
	jwtToken := mintTestAdminJWT(t, s.jwtKey)

	rec := keyRequest(t, h, "POST", "/api/tasks", jwtToken, `{"name":"approve-api","description":"d","goal":"g","coverage_enabled":true,"domain_coverage_enabled":true}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create task got %d: %s", rec.Code, rec.Body.String())
	}
	var taskDTO TaskDTO
	_ = json.Unmarshal(rec.Body.Bytes(), &taskDTO)
	taskObj, _ := s.m.Task(taskDTO.ID)
	tid, _ := strconv.ParseInt(taskDTO.ID, 10, 64)

	as := s.m.Assets()
	suffix := fmt.Sprintf("appr-api-%d.test", time.Now().UnixNano())
	if _, err := as.AddAgentScope(tid, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	var epID, blockedEpID int64
	if err := s.m.pg.QueryRow(`INSERT INTO assets(type, domain, root_domain, url, method) VALUES ('endpoint', $1, $1, $2, 'GET') RETURNING id`,
		suffix, "https://"+suffix+"/health").Scan(&epID); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.QueryRow(`INSERT INTO assets(type, domain, root_domain, url, method) VALUES ('endpoint', $1, $2, $3, 'GET') RETURNING id`,
		"deny."+suffix, suffix, "https://deny."+suffix+"/health").Scan(&blockedEpID); err != nil {
		t.Fatal(err)
	}

	intentID, err := taskObj.Store.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: tid, ExplorationID: taskObj.ExpID, Summary: "check health endpoint",
		CoverageTargets: []db.CoverageTarget{
			{AssetID: epID, Domain: "business_logic"},
			{AssetID: epID, Domain: "file_deserialization"},
			{AssetID: epID, Domain: "authentication"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	factID, err := taskObj.Store.RecordFactWithCoverage(db.RecordFactWithCoverageInput{
		TaskID: tid, ExplorationID: taskObj.ExpID, IntentID: intentID, OwnerNodeID: intentID,
		Role: db.CoverageSourceWorker, Worker: "work#1",
		Summary: "health returns static ok", Evidence: "GET /health -> 200 {\"ok\":true}", Confidence: "observed",
		AssetIDs: []int64{epID},
		Claims: []db.FactCoverageClaimInput{
			{AssetID: epID, Domain: "business_logic", Status: db.CoverageStatusNotApplicable, Reason: "stateless liveness check"},
			{AssetID: epID, Domain: "file_deserialization", Status: db.CoverageStatusNotApplicable, Reason: "no file or body parser"},
			{AssetID: epID, Domain: "authentication", Status: db.CoverageStatusCovered, Outcome: db.CoverageOutcomeNoIssue, Method: "GET /health unauthenticated probe"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := taskObj.Store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}

	var blClaimID, fileClaimID, authClaimID int64
	_ = s.m.pg.QueryRow(`SELECT id FROM coverage_claims WHERE task_id=$1 AND asset_id=$2 AND domain='business_logic'`, tid, epID).Scan(&blClaimID)
	_ = s.m.pg.QueryRow(`SELECT id FROM coverage_claims WHERE task_id=$1 AND asset_id=$2 AND domain='file_deserialization'`, tid, epID).Scan(&fileClaimID)
	_ = s.m.pg.QueryRow(`SELECT id FROM coverage_claims WHERE task_id=$1 AND asset_id=$2 AND domain='authentication'`, tid, epID).Scan(&authClaimID)

	// Blocked asset pending N/A claim (later blocked by task intercept rule).
	denyFact, _ := taskObj.Store.AddNode(db.KindFact, map[string]any{"summary": "deny", "evidence": "GET /health -> 200", "confidence": "observed"}, 5, "confirmed", "work#1", []int64{blockedEpID})
	denyClaimID, err := as.UpsertCoverageClaim(db.CoverageClaimInput{
		TaskID: tid, AssetID: blockedEpID, Domain: "business_logic", Status: db.CoverageStatusNotApplicable,
		EvidenceNodeID: &denyFact, Reason: "static check", Source: db.CoverageSourceWorker, CreatedBy: "work#1", EvidenceText: "GET /health -> 200",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1, true, 'block', 'exact_domain', $2, 'deny')`, tid, "deny."+suffix); err != nil {
		t.Fatal(err)
	}

	approvePath := fmt.Sprintf("/api/tasks/%s/coverage/claims/%d/approve", taskDTO.ID, blClaimID)

	// Unauthenticated request -> 401.
	if r := keyRequest(t, h, "POST", approvePath, "", `{}`); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated approve expected 401, got %d", r.Code)
	}

	// API key scopes: tasks:read, tasks:write, mcp:read-only -> 403; mcp:write -> 200.
	tasksReadKey := createTestAPIKey(t, h, jwtToken, "tr-appr", []string{scopeTasksRead})
	tasksWriteKey := createTestAPIKey(t, h, jwtToken, "tw-appr", []string{scopeTasksWrite})
	mcpReadOnlyKey := createTestAPIKey(t, h, jwtToken, "mr-appr", []string{scopeMCPRead})
	mcpWriteKey := createTestAPIKey(t, h, jwtToken, "mw-appr", []string{scopeMCPRead, scopeMCPWrite})
	for name, key := range map[string]string{"tasks:read": tasksReadKey, "tasks:write": tasksWriteKey, "mcp:read": mcpReadOnlyKey} {
		if r := keyRequest(t, h, "POST", approvePath, key, `{}`); r.Code != http.StatusForbidden {
			t.Fatalf("%s key expected 403 on approve, got %d: %s", name, r.Code, r.Body.String())
		}
	}

	// Spoofed/unknown fields and weak reason -> 400.
	if r := keyRequest(t, h, "POST", approvePath, jwtToken, `{"approved_by":"spoofed"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("unknown field approved_by expected 400, got %d: %s", r.Code, r.Body.String())
	}
	if r := keyRequest(t, h, "POST", approvePath, jwtToken, `{"reason":"ok"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("weak approval reason expected 400, got %d: %s", r.Code, r.Body.String())
	}

	// Disabled flag -> 409 Conflict; re-enable restores approval.
	if r := keyRequest(t, h, "PATCH", "/api/tasks/"+taskDTO.ID, jwtToken, `{"domain_coverage_enabled":false}`); r.Code != http.StatusOK {
		t.Fatalf("disable flag failed: %d %s", r.Code, r.Body.String())
	}
	if r := keyRequest(t, h, "POST", approvePath, jwtToken, `{}`); r.Code != http.StatusConflict {
		t.Fatalf("disabled flag expected 409, got %d: %s", r.Code, r.Body.String())
	}
	if r := keyRequest(t, h, "PATCH", "/api/tasks/"+taskDTO.ID, jwtToken, `{"domain_coverage_enabled":true}`); r.Code != http.StatusOK {
		t.Fatalf("re-enable flag failed: %d %s", r.Code, r.Body.String())
	}

	// Non-N/A claim -> 400; missing claim -> 404; intercepted asset -> 403.
	if r := keyRequest(t, h, "POST", fmt.Sprintf("/api/tasks/%s/coverage/claims/%d/approve", taskDTO.ID, authClaimID), jwtToken, `{"reason":"Verified the covered claim needs no approval"}`); r.Code != http.StatusBadRequest {
		t.Fatalf("covered claim approval expected 400, got %d: %s", r.Code, r.Body.String())
	}
	if r := keyRequest(t, h, "POST", fmt.Sprintf("/api/tasks/%s/coverage/claims/99999999/approve", taskDTO.ID), jwtToken, `{"reason":"Verified static JSON liveness response"}`); r.Code != http.StatusNotFound {
		t.Fatalf("missing claim expected 404, got %d: %s", r.Code, r.Body.String())
	}
	if r := keyRequest(t, h, "POST", fmt.Sprintf("/api/tasks/%s/coverage/claims/%d/approve", taskDTO.ID, denyClaimID), jwtToken, `{"reason":"Verified static JSON liveness response"}`); r.Code != http.StatusForbidden {
		t.Fatalf("intercepted asset approval expected 403, got %d: %s", r.Code, r.Body.String())
	}

	// Admin JWT approval succeeds, preserves proposal evidence & history, and reduces denominator.
	okRec := keyRequest(t, h, "POST", approvePath, jwtToken, `{"reason":"Verified static JSON liveness response"}`)
	if okRec.Code != http.StatusOK {
		t.Fatalf("admin JWT approve expected 200, got %d: %s", okRec.Code, okRec.Body.String())
	}
	var approved db.CoverageClaimRecord
	if err := json.Unmarshal(okRec.Body.Bytes(), &approved); err != nil {
		t.Fatal(err)
	}
	if approved.Status != db.CoverageStatusNotApplicable || approved.ApprovalState != db.CoverageApprovalApproved ||
		approved.ApprovedBy != "ARTIFEX" || approved.ApprovedAt == nil ||
		approved.EvidenceNodeID == nil || *approved.EvidenceNodeID != factID || len(approved.EvidenceHistory) != 1 {
		t.Fatalf("unexpected approved record: %+v", approved)
	}

	// Second approval on already-approved claim -> 409 Conflict.
	if r := keyRequest(t, h, "POST", approvePath, jwtToken, `{"reason":"Verified static JSON liveness response"}`); r.Code != http.StatusConflict {
		t.Fatalf("duplicate approval expected 409, got %d: %s", r.Code, r.Body.String())
	}

	// mcp:write API key approves second pending N/A claim and records key principal.
	mcpApprovePath := fmt.Sprintf("/api/tasks/%s/coverage/claims/%d/approve", taskDTO.ID, fileClaimID)
	mcpRec := keyRequest(t, h, "POST", mcpApprovePath, mcpWriteKey, `{"reason":"Confirmed no file upload or body parsing"}`)
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("mcp:write approve expected 200, got %d: %s", mcpRec.Code, mcpRec.Body.String())
	}
	var mcpApproved db.CoverageClaimRecord
	_ = json.Unmarshal(mcpRec.Body.Bytes(), &mcpApproved)
	if !strings.HasPrefix(mcpApproved.ApprovedBy, "ARTIFEX (api_key:") || mcpApproved.ApprovalState != db.CoverageApprovalApproved {
		t.Fatalf("unexpected mcp:write approver: %+v", mcpApproved)
	}

	// Verify /coverage reflects reduced denominator and /coverage/gaps no longer surfaces approved N/A pairs.
	covRec := keyRequest(t, h, "GET", "/api/tasks/"+taskDTO.ID+"/coverage", jwtToken, "")
	var covResp db.Coverage
	_ = json.Unmarshal(covRec.Body.Bytes(), &covResp)
	if covResp.DomainCoverage == nil || covResp.DomainCoverage.NotApplicable != 2 {
		t.Fatalf("expected not_applicable=2 after two approvals, got %+v", covResp.DomainCoverage)
	}
	gapsRec := keyRequest(t, h, "GET", "/api/tasks/"+taskDTO.ID+"/coverage/gaps?domain=business_logic", jwtToken, "")
	var gapPage db.CoverageGapPage
	_ = json.Unmarshal(gapsRec.Body.Bytes(), &gapPage)
	for _, g := range gapPage.Gaps {
		if g.AssetID == epID && g.Domain == "business_logic" {
			t.Fatalf("approved N/A pair still appeared in /coverage/gaps: %+v", g)
		}
	}
}

type blockingCoverageProvider struct {
	started chan struct{}
	release chan struct{}
}

func (p *blockingCoverageProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(y func(llm.StreamEvent, error) bool) {
		select {
		case p.started <- struct{}{}:
		default:
		}
		if !y(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		if !y(llm.StreamEvent{Type: llm.SETextDelta, Text: "working on long intent"}, nil) {
			return
		}
		select {
		case <-p.release:
			y(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
		case <-ctx.Done():
			y(llm.StreamEvent{}, ctx.Err())
		}
	}
}

func (p *blockingCoverageProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	select {
	case p.started <- struct{}{}:
	default:
	}
	select {
	case <-p.release:
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	case <-ctx.Done():
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}
}

func TestDomainCoverageEngineLongRunningReservationRenewalAndConcurrentStop(t *testing.T) {
	s := keyTestServer(t)
	setupCtx, setupCancel := context.WithCancel(context.Background())
	setupCancel()
	s.ctx = setupCtx
	runCtx, runCancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		runCancel()
		s.engine.StopAll()
	})
	s.engine.reservationTTL = 160 * time.Millisecond
	s.engine.reservationRenewInterval = 40 * time.Millisecond

	h := s.Handler()
	jwtToken := mintTestAdminJWT(t, s.jwtKey)
	rec := keyRequest(t, h, "POST", "/api/tasks", jwtToken, `{"name":"long-worker-lease","description":"d","goal":"g","coverage_enabled":true,"domain_coverage_enabled":true}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create task got %d: %s", rec.Code, rec.Body.String())
	}
	var dto TaskDTO
	_ = json.Unmarshal(rec.Body.Bytes(), &dto)
	taskObj, _ := s.m.Task(dto.ID)
	tid, _ := strconv.ParseInt(dto.ID, 10, 64)

	as := s.m.Assets()
	suffix := fmt.Sprintf("lease-%d.test", time.Now().UnixNano())
	if _, err := as.AddAgentScope(tid, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	var epID int64
	if err := s.m.pg.QueryRow(`INSERT INTO assets(type, domain, root_domain, url, method) VALUES ('endpoint', $1, $1, $2, 'POST') RETURNING id`,
		suffix, "https://"+suffix+"/slow").Scan(&epID); err != nil {
		t.Fatal(err)
	}

	// Create active intent A and unworked stale intent B, both with short 160ms initial TTL.
	activeIntentID, err := taskObj.Store.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: tid, ExplorationID: taskObj.ExpID, Summary: "unlimited long-running worker",
		CoverageTargets: []db.CoverageTarget{{AssetID: epID, Domain: "xss"}},
		ReservationTTL:  160 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	staleIntentID, err := taskObj.Store.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: tid, ExplorationID: taskObj.ExpID, Summary: "stale unworked intent",
		CoverageTargets: []db.CoverageTarget{{AssetID: epID, Domain: "injection"}},
		ReservationTTL:  160 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	var initialExpiresAt time.Time
	if err := s.m.pg.QueryRow(`SELECT expires_at FROM coverage_reservations WHERE intent_id=$1`, activeIntentID).Scan(&initialExpiresAt); err != nil {
		t.Fatal(err)
	}

	// Claim activeIntent (verifying ClaimIntent renews to default 2h TTL), then pin a short 160ms lease
	// right before runIntent so the test genuinely exercises periodic worker heartbeat renewal past TTL!
	if ok, err := taskObj.Store.ClaimIntent(activeIntentID, "work#1"); err != nil || !ok {
		t.Fatalf("ClaimIntent failed: ok=%v err=%v", ok, err)
	}
	var claimedExpiresAt time.Time
	if err := s.m.pg.QueryRow(`SELECT expires_at FROM coverage_reservations WHERE intent_id=$1`, activeIntentID).Scan(&claimedExpiresAt); err != nil {
		t.Fatal(err)
	}
	if time.Until(claimedExpiresAt) < time.Hour+50*time.Minute {
		t.Fatalf("ClaimIntent did not renew reservation to default TTL: remaining=%v", time.Until(claimedExpiresAt))
	}
	if _, err := s.m.pg.Exec(`UPDATE coverage_reservations SET expires_at = now() + interval '160 milliseconds' WHERE intent_id=$1`, activeIntentID); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.QueryRow(`SELECT expires_at FROM coverage_reservations WHERE intent_id=$1`, activeIntentID).Scan(&initialExpiresAt); err != nil {
		t.Fatal(err)
	}
	activeNode, err := taskObj.Store.GetNode(activeIntentID)
	if err != nil || activeNode == nil {
		t.Fatalf("GetNode active intent failed: %v", err)
	}
	prov := &blockingCoverageProvider{started: make(chan struct{}, 1), release: make(chan struct{})}
	worker := agent.NewWorker(prov, "mock", t.TempDir(), nil, 128000, 0)
	worker.SetRunTimeout(0) // Unlimited worker budget.

	if !s.engine.beginTaskOperation(taskObj.ID) {
		t.Fatal("beginTaskOperation failed")
	}
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		defer s.engine.decInflight(taskObj.ID)
		s.engine.runIntent(runCtx, taskObj, "work#1", worker, activeNode, "", "")
	}()

	select {
	case <-prov.started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not start provider call")
	}

	// Wait past initial 160ms TTL in two ticks to verify continuous periodic renewal (equivalent to >2h unlimited run).
	time.Sleep(110 * time.Millisecond)
	var midExpiresAt time.Time
	if err := s.m.pg.QueryRow(`SELECT expires_at FROM coverage_reservations WHERE intent_id=$1`, activeIntentID).Scan(&midExpiresAt); err != nil {
		t.Fatalf("active worker reservation missing mid-run: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	var renewedExpiresAt time.Time
	var activeStillValid bool
	if err := s.m.pg.QueryRow(`SELECT expires_at, expires_at > now() FROM coverage_reservations WHERE intent_id=$1`, activeIntentID).Scan(&renewedExpiresAt, &activeStillValid); err != nil {
		t.Fatalf("active worker reservation vanished while still running: %v", err)
	}
	if !activeStillValid || !renewedExpiresAt.After(initialExpiresAt) || !renewedExpiresAt.After(midExpiresAt) {
		t.Fatalf("active worker reservation did not continuously renew past initial TTL: initial=%v mid=%v renewed=%v valid=%v", initialExpiresAt, midExpiresAt, renewedExpiresAt, activeStillValid)
	}

	// Active pair stays excluded from planner gaps and rejects duplicate reservation; stale pair IS expired and re-reservable.
	gapPage, err := as.ListPlannerCoverageGaps(tid, db.CoverageGapFilter{Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	var sawStaleInjection bool
	for _, g := range gapPage.Gaps {
		if g.AssetID == epID && g.Domain == "xss" {
			t.Fatalf("running worker pair (ep, xss) leaked into unreserved gaps past initial TTL")
		}
		if g.AssetID == epID && g.Domain == "injection" {
			sawStaleInjection = true
		}
	}
	if !sawStaleInjection {
		t.Fatalf("stale unworked intent #%d pair (ep, injection) should expire and reappear in gaps", staleIntentID)
	}
	if _, err := taskObj.Store.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: tid, ExplorationID: taskObj.ExpID, Summary: "dup active xss",
		CoverageTargets: []db.CoverageTarget{{AssetID: epID, Domain: "xss"}},
	}); !errors.Is(err, db.ErrCoverageReservationConflict) {
		t.Fatalf("duplicate reservation against active long-running worker must fail, got %v", err)
	}
	if _, err := taskObj.Store.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: tid, ExplorationID: taskObj.ExpID, Summary: "takeover stale injection",
		CoverageTargets: []db.CoverageTarget{{AssetID: epID, Domain: "injection"}},
	}); err != nil {
		t.Fatalf("expired stale pair should be re-reservable while active worker keeps its reservation: %v", err)
	}

	// Finish active worker cleanly and verify reservation is released with zero post-finish resurrection.
	close(prov.release)
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not finish after release")
	}
	time.Sleep(80 * time.Millisecond)
	var afterDoneCount int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, activeIntentID).Scan(&afterDoneCount)
	if afterDoneCount != 0 {
		t.Fatalf("completed intent retained %d reservations, want 0", afterDoneCount)
	}

	// Concurrent renewal + KillWork stop releases reservation cleanly without leaking goroutines or rows.
	killIntentID, err := taskObj.Store.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: tid, ExplorationID: taskObj.ExpID, Summary: "kill while renewing",
		CoverageTargets: []db.CoverageTarget{{AssetID: epID, Domain: "ssrf"}},
		ReservationTTL:  160 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := taskObj.Store.ClaimIntent(killIntentID, "work#2"); err != nil || !ok {
		t.Fatalf("ClaimIntent killIntent failed: ok=%v err=%v", ok, err)
	}
	killNode, _ := taskObj.Store.GetNode(killIntentID)
	killProv := &blockingCoverageProvider{started: make(chan struct{}, 1), release: make(chan struct{})}
	killWorker := agent.NewWorker(killProv, "mock", t.TempDir(), nil, 128000, 0)
	if !s.engine.beginTaskOperation(taskObj.ID) {
		t.Fatal("beginTaskOperation failed")
	}
	killDone := make(chan struct{})
	go func() {
		defer close(killDone)
		defer s.engine.decInflight(taskObj.ID)
		s.engine.runIntent(runCtx, taskObj, "work#2", killWorker, killNode, "", "")
	}()
	select {
	case <-killProv.started:
	case <-time.After(5 * time.Second):
		t.Fatal("kill worker did not start")
	}
	time.Sleep(90 * time.Millisecond)
	if err := s.engine.KillWork(killIntentID); err != nil {
		t.Fatalf("KillWork failed: %v", err)
	}
	select {
	case <-killDone:
	case <-time.After(5 * time.Second):
		t.Fatal("killed worker did not exit")
	}
	time.Sleep(90 * time.Millisecond)
	var afterKillCount int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, killIntentID).Scan(&afterKillCount)
	if afterKillCount != 0 {
		t.Fatalf("killed intent retained %d reservations, want 0", afterKillCount)
	}
	if killedNode, _ := taskObj.Store.GetNode(killIntentID); killedNode == nil || killedNode.State != "stopped" {
		t.Fatalf("killed intent expected state=stopped, got %+v", killedNode)
	}
}

func TestDomainCoverageApproveClaimAPIRequiresConcreteReason(t *testing.T) {
	s := keyTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.ctx = ctx
	h := s.Handler()
	jwtToken := mintTestAdminJWT(t, s.jwtKey)

	rec := keyRequest(t, h, "POST", "/api/tasks", jwtToken, `{"name":"approve-reason","description":"d","goal":"g","coverage_enabled":true,"domain_coverage_enabled":true}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create task got %d: %s", rec.Code, rec.Body.String())
	}
	var taskDTO TaskDTO
	_ = json.Unmarshal(rec.Body.Bytes(), &taskDTO)
	taskObj, _ := s.m.Task(taskDTO.ID)
	tid, _ := strconv.ParseInt(taskDTO.ID, 10, 64)

	as := s.m.Assets()
	suffix := fmt.Sprintf("approve-reason-%d.test", time.Now().UnixNano())
	if _, err := as.AddAgentScope(tid, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	var epID int64
	if err := s.m.pg.QueryRow(`INSERT INTO assets(type, domain, root_domain, url, method) VALUES ('endpoint', $1, $1, $2, 'GET') RETURNING id`,
		suffix, "https://"+suffix+"/health").Scan(&epID); err != nil {
		t.Fatal(err)
	}
	intentID, err := taskObj.Store.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: tid, ExplorationID: taskObj.ExpID, Summary: "check health endpoint",
		CoverageTargets: []db.CoverageTarget{{AssetID: epID, Domain: "business_logic"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := taskObj.Store.RecordFactWithCoverage(db.RecordFactWithCoverageInput{
		TaskID: tid, ExplorationID: taskObj.ExpID, IntentID: intentID, OwnerNodeID: intentID,
		Role: db.CoverageSourceWorker, Worker: "work#1",
		Summary: "health returns static ok", Evidence: `GET /health -> 200 {"ok":true}`, Confidence: "observed",
		AssetIDs: []int64{epID},
		Claims:   []db.FactCoverageClaimInput{{AssetID: epID, Domain: "business_logic", Status: db.CoverageStatusNotApplicable, Reason: "stateless liveness check"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := taskObj.Store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	var claimID int64
	if err := s.m.pg.QueryRow(`SELECT id FROM coverage_claims WHERE task_id=$1 AND asset_id=$2 AND domain='business_logic'`, tid, epID).Scan(&claimID); err != nil {
		t.Fatal(err)
	}
	approvePath := fmt.Sprintf("/api/tasks/%s/coverage/claims/%d/approve", taskDTO.ID, claimID)
	pendingApproval := func() bool {
		var approved bool
		if err := s.m.pg.QueryRow(`SELECT approved_by IS NOT NULL FROM coverage_claims WHERE id=$1`, claimID).Scan(&approved); err != nil {
			t.Fatalf("claim state: %v", err)
		}
		return !approved
	}

	// Existing authorization/flag guards must answer before body parsing.
	if r := keyRequest(t, h, "POST", approvePath, "", `{"reason":"Verified static JSON liveness response"}`); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated approve expected 401, got %d: %s", r.Code, r.Body.String())
	}
	tasksReadKey := createTestAPIKey(t, h, jwtToken, "tr-reason", []string{scopeTasksRead})
	if r := keyRequest(t, h, "POST", approvePath, tasksReadKey, `{"reason":"Verified static JSON liveness response"}`); r.Code != http.StatusForbidden {
		t.Fatalf("tasks:read key expected 403, got %d: %s", r.Code, r.Body.String())
	}
	if r := keyRequest(t, h, "PATCH", "/api/tasks/"+taskDTO.ID, jwtToken, `{"domain_coverage_enabled":false}`); r.Code != http.StatusOK {
		t.Fatalf("disable flag failed: %d %s", r.Code, r.Body.String())
	}
	if r := keyRequest(t, h, "POST", approvePath, jwtToken, `{"reason":"Verified static JSON liveness response"}`); r.Code != http.StatusConflict {
		t.Fatalf("disabled flag expected 409, got %d: %s", r.Code, r.Body.String())
	}
	if r := keyRequest(t, h, "PATCH", "/api/tasks/"+taskDTO.ID, jwtToken, `{"domain_coverage_enabled":true}`); r.Code != http.StatusOK {
		t.Fatalf("re-enable flag failed: %d %s", r.Code, r.Body.String())
	}

	// Every non-concrete body must be rejected with 400 and leave the claim pending.
	for _, tc := range []struct{ name, body string }{
		{"empty body", ""},
		{"empty object", `{}`},
		{"whitespace reason", `{"reason":"   "}`},
		{"weak reason", `{"reason":"ok"}`},
		{"trailing tokens", `{"reason":"Verified static JSON liveness response"} {"reason":"again"}`},
	} {
		if r := keyRequest(t, h, "POST", approvePath, jwtToken, tc.body); r.Code != http.StatusBadRequest {
			t.Fatalf("%s expected 400, got %d: %s", tc.name, r.Code, r.Body.String())
		}
		if !pendingApproval() {
			t.Fatalf("%s must not mutate the pending claim", tc.name)
		}
	}

	// A concrete reason still approves the claim.
	if r := keyRequest(t, h, "POST", approvePath, jwtToken, `{"reason":"Verified static JSON liveness response has no workflow"}`); r.Code != http.StatusOK {
		t.Fatalf("valid approval expected 200, got %d: %s", r.Code, r.Body.String())
	}
	var approvedState string
	if err := s.m.pg.QueryRow(`SELECT COALESCE(approved_by,'') FROM coverage_claims WHERE id=$1`, claimID).Scan(&approvedState); err != nil {
		t.Fatal(err)
	}
	if approvedState == "" {
		t.Fatal("valid approval did not record approved_by")
	}
}

func TestDomainCoverageEngineQueuedOpenLeaseRenewalWithoutPlannerRounds(t *testing.T) {
	s := keyTestServer(t)
	setupCtx, setupCancel := context.WithCancel(context.Background())
	setupCancel()
	s.ctx = setupCtx
	runCtx, runCancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		runCancel()
		s.engine.StopAll()
	})
	s.engine.reservationTTL = 220 * time.Millisecond
	s.engine.reservationRenewInterval = 40 * time.Millisecond
	// Dummy runtime so the readiness gate passes without any real provider.
	s.engine.SetAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return &agent.Planner{}, &agent.Worker{} })

	h := s.Handler()
	jwtToken := mintTestAdminJWT(t, s.jwtKey)
	createCovTask := func(name string) (TaskDTO, *Task, int64) {
		t.Helper()
		rec := keyRequest(t, h, "POST", "/api/tasks", jwtToken,
			fmt.Sprintf(`{"name":%q,"description":"d","goal":"g","coverage_enabled":true,"domain_coverage_enabled":true}`, name))
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s got %d: %s", name, rec.Code, rec.Body.String())
		}
		var dto TaskDTO
		_ = json.Unmarshal(rec.Body.Bytes(), &dto)
		taskObj, ok := s.m.Task(dto.ID)
		if !ok {
			t.Fatalf("task %s not registered", dto.ID)
		}
		tid, _ := strconv.ParseInt(dto.ID, 10, 64)
		return dto, taskObj, tid
	}

	_, activeTask, activeTID := createCovTask("queued-lease")
	// Goalless task: the planner branch never runs, so no planning rounds fire.
	if _, err := s.m.pg.Exec(`UPDATE exploration_nodes SET state='met' WHERE exploration_id=$1 AND kind='goal'`, activeTask.ExpID); err != nil {
		t.Fatal(err)
	}
	suffix := fmt.Sprintf("queued-lease-%d.test", time.Now().UnixNano())
	as := s.m.Assets()
	if _, err := as.AddAgentScope(activeTID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	var epID int64
	if err := s.m.pg.QueryRow(`INSERT INTO assets(type, domain, root_domain, url, method) VALUES ('endpoint', $1, $1, $2, 'POST') RETURNING id`,
		suffix, "https://"+suffix+"/slow").Scan(&epID); err != nil {
		t.Fatal(err)
	}
	queuedIntent, err := activeTask.Store.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: activeTID, ExplorationID: activeTask.ExpID, Summary: "queued xss work",
		CoverageTargets: []db.CoverageTarget{{AssetID: epID, Domain: "xss"}},
		ReservationTTL:  220 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	// A paused task running its loop must not renew its reservation; it must expire cleanly.
	pausedDTO, pausedTask, pausedTID := createCovTask("paused-stale-lease")
	if _, err := as.AddAgentScope(pausedTID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	staleIntent, err := pausedTask.Store.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: pausedTID, ExplorationID: pausedTask.ExpID, Summary: "stale paused work",
		CoverageTargets: []db.CoverageTarget{{AssetID: epID, Domain: "xss"}},
		ReservationTTL:  160 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := keyRequest(t, h, "POST", "/api/tasks/"+pausedDTO.ID+"/control", jwtToken, `{"action":"pause"}`); r.Code != http.StatusOK {
		t.Fatalf("pause %s got %d: %s", pausedDTO.ID, r.Code, r.Body.String())
	}

	// Drain creation-time wakes so both loops start idle, then run plannerLoop on both tasks.
	for _, tk := range []*Task{activeTask, pausedTask} {
		select {
		case <-tk.notify:
		default:
		}
	}
	// Pin short leases immediately before the loops start so only active renewal keeps activeTask alive.
	if _, err := s.m.pg.Exec(`UPDATE coverage_reservations SET expires_at = now() + interval '220 milliseconds' WHERE intent_id=$1`, queuedIntent); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE coverage_reservations SET expires_at = now() + interval '160 milliseconds' WHERE intent_id=$1`, staleIntent); err != nil {
		t.Fatal(err)
	}
	var initialExpiresAt time.Time
	if err := s.m.pg.QueryRow(`SELECT expires_at FROM coverage_reservations WHERE intent_id=$1`, queuedIntent).Scan(&initialExpiresAt); err != nil {
		t.Fatal(err)
	}
	loopDone := make(chan struct{})
	pausedLoopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		s.engine.plannerLoop(runCtx, activeTask)
	}()
	go func() {
		defer close(pausedLoopDone)
		s.engine.plannerLoop(runCtx, pausedTask)
	}()

	time.Sleep(700 * time.Millisecond) // > 3 lease TTLs

	var renewedExpiresAt time.Time
	var stillValid bool
	if err := s.m.pg.QueryRow(`SELECT expires_at, expires_at > now() FROM coverage_reservations WHERE intent_id=$1`, queuedIntent).Scan(&renewedExpiresAt, &stillValid); err != nil {
		t.Fatalf("queued intent reservation vanished: %v", err)
	}
	if !stillValid || !renewedExpiresAt.After(initialExpiresAt) {
		t.Fatalf("queued open intent lease was not renewed past its TTL: initial=%v renewed=%v valid=%v", initialExpiresAt, renewedExpiresAt, stillValid)
	}
	var rounds int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='round'`, activeTask.ExpID).Scan(&rounds); err != nil {
		t.Fatal(err)
	}
	if rounds != 0 {
		t.Fatalf("queued lease renewal must not fire planning rounds, got %d", rounds)
	}
	var staleExpired bool
	if err := s.m.pg.QueryRow(`SELECT expires_at <= now() FROM coverage_reservations WHERE intent_id=$1`, staleIntent).Scan(&staleExpired); err != nil || !staleExpired {
		t.Fatalf("paused task stale reservation should expire without renewal: expired=%v err=%v", staleExpired, err)
	}

	// The paused task's dead reservation is purged on the next write and never touches the active lease.
	if _, err := pausedTask.Store.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: pausedTID, ExplorationID: pausedTask.ExpID, Summary: "takes over stale paused pair",
		CoverageTargets: []db.CoverageTarget{{AssetID: epID, Domain: "xss"}},
	}); err != nil {
		t.Fatalf("paused task stale reservation should be purged for a new intent: %v", err)
	}
	var staleRows int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, staleIntent).Scan(&staleRows); err != nil || staleRows != 0 {
		t.Fatalf("paused task stale reservation should be purged, rows=%d err=%v", staleRows, err)
	}
	var activeStillValid bool
	if err := s.m.pg.QueryRow(`SELECT expires_at > now() FROM coverage_reservations WHERE intent_id=$1`, queuedIntent).Scan(&activeStillValid); err != nil || !activeStillValid {
		t.Fatalf("active queued lease must survive the paused task purge: valid=%v err=%v", activeStillValid, err)
	}
	runCancel()
	for _, ch := range []chan struct{}{loopDone, pausedLoopDone} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("planner loop did not exit on cancel")
		}
	}
}

func TestDomainCoverageNewTaskDefaultsAPIAndTools(t *testing.T) {
	s := keyTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.ctx = ctx
	h := s.Handler()
	jwtToken := mintTestAdminJWT(t, s.jwtKey)

	createTask := func(name, extra string) TaskDTO {
		t.Helper()
		body := fmt.Sprintf(`{"name":%q,"description":"d","goal":"g"%s}`, name, extra)
		rec := keyRequest(t, h, "POST", "/api/tasks", jwtToken, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s got %d: %s", name, rec.Code, rec.Body.String())
		}
		var dto TaskDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
			t.Fatal(err)
		}
		return dto
	}
	assertDomainSurface := func(taskID string, wantVisible bool) {
		t.Helper()
		covRec := keyRequest(t, h, "GET", "/api/tasks/"+taskID+"/coverage", jwtToken, "")
		if covRec.Code != 200 {
			t.Fatalf("coverage %s got %d: %s", taskID, covRec.Code, covRec.Body.String())
		}
		if hasDomain := strings.Contains(covRec.Body.String(), `"domain_coverage"`); hasDomain != wantVisible {
			t.Fatalf("task %s coverage domain_coverage visible=%v, want %v: %s", taskID, hasDomain, wantVisible, covRec.Body.String())
		}
		for _, suffix := range []string{"/coverage/gaps", "/coverage/claims"} {
			rec := keyRequest(t, h, "GET", "/api/tasks/"+taskID+suffix, jwtToken, "")
			if rec.Code != 200 {
				t.Fatalf("task %s %s got %d: %s", taskID, suffix, rec.Code, rec.Body.String())
			}
			want := fmt.Sprintf(`"enabled":%v`, wantVisible)
			if !strings.Contains(rec.Body.String(), want) {
				t.Fatalf("task %s %s missing %s: %s", taskID, suffix, want, rec.Body.String())
			}
		}
	}

	// 1. Omitted flag defaults domain coverage ON for REST-created tasks.
	defaultDTO := createTask("api-default-domain", "")
	if !defaultDTO.CoverageEnabled || !defaultDTO.DomainCoverageEnabled {
		t.Fatalf("default REST task flags = (%v,%v), want (true,true)", defaultDTO.CoverageEnabled, defaultDTO.DomainCoverageEnabled)
	}
	if task, ok := s.m.Task(defaultDTO.ID); !ok || !task.EffectiveDomainCoverage() {
		t.Fatalf("default REST task must be effectively domain-coverage enabled: ok=%v task=%+v", ok, task)
	}
	assertDomainSurface(defaultDTO.ID, true)

	// 2. Explicit false persists and hides domain coverage APIs/UI data.
	explicitOff := createTask("api-explicit-domain-off", `,"domain_coverage_enabled":false`)
	if !explicitOff.CoverageEnabled || explicitOff.DomainCoverageEnabled {
		t.Fatalf("explicit false REST task flags = (%v,%v), want (true,false)", explicitOff.CoverageEnabled, explicitOff.DomainCoverageEnabled)
	}
	if task, ok := s.m.Task(explicitOff.ID); !ok || task.EffectiveDomainCoverage() {
		t.Fatalf("explicit false task must not be effectively enabled: ok=%v task=%+v", ok, task)
	}
	assertDomainSurface(explicitOff.ID, false)

	// 3. coverage_enabled=false alone disables domain coverage without an explicit false.
	coverageOff := createTask("api-coverage-off", `,"coverage_enabled":false`)
	if coverageOff.CoverageEnabled || coverageOff.DomainCoverageEnabled {
		t.Fatalf("coverage_disabled REST task flags = (%v,%v), want (false,false)", coverageOff.CoverageEnabled, coverageOff.DomainCoverageEnabled)
	}
	assertDomainSurface(coverageOff.ID, false)

	// 4. Explicit contradictory flags still rejected.
	badRec := keyRequest(t, h, "POST", "/api/tasks", jwtToken, `{"name":"api-bad-combo","description":"d","goal":"g","coverage_enabled":false,"domain_coverage_enabled":true}`)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("contradictory flags got %d: %s", badRec.Code, badRec.Body.String())
	}

	// 5. PATCH false hides domain surface; PATCH true restores it.
	if rec := keyRequest(t, h, "PATCH", "/api/tasks/"+defaultDTO.ID, jwtToken, `{"domain_coverage_enabled":false}`); rec.Code != 200 {
		t.Fatalf("disable PATCH got %d: %s", rec.Code, rec.Body.String())
	}
	assertDomainSurface(defaultDTO.ID, false)
	if rec := keyRequest(t, h, "PATCH", "/api/tasks/"+defaultDTO.ID, jwtToken, `{"domain_coverage_enabled":true}`); rec.Code != 200 {
		t.Fatalf("re-enable PATCH got %d: %s", rec.Code, rec.Body.String())
	}
	assertDomainSurface(defaultDTO.ID, true)

	// 6. Integration API key tasks follow the same default and explicit false.
	mcpKey := createTestAPIKey(t, h, jwtToken, "domain-default-key", []string{scopeMCPRead, scopeMCPWrite, scopeTasksWrite})
	intCreate := func(name, externalID, extra string) TaskDTO {
		t.Helper()
		body := fmt.Sprintf(`{"name":%q,"description":"d","goal":"g","external_request_id":%q,"scope":{"targets":[{"kind":"hostname","value":"ex.test"}]}%s}`, name, externalID, extra)
		rec := keyRequest(t, h, "POST", "/api/tasks", mcpKey, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("integration create %s got %d: %s", name, rec.Code, rec.Body.String())
		}
		var dto TaskDTO
		if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
			t.Fatal(err)
		}
		return dto
	}
	intDefault := intCreate("int-default-domain", "req-domain-default-1", "")
	if !intDefault.CoverageEnabled || !intDefault.DomainCoverageEnabled {
		t.Fatalf("integration default flags = (%v,%v), want (true,true)", intDefault.CoverageEnabled, intDefault.DomainCoverageEnabled)
	}
	intOff := intCreate("int-explicit-domain-off", "req-domain-default-2", `,"domain_coverage_enabled":false`)
	if !intOff.CoverageEnabled || intOff.DomainCoverageEnabled {
		t.Fatalf("integration explicit false flags = (%v,%v), want (true,false)", intOff.CoverageEnabled, intOff.DomainCoverageEnabled)
	}
	intNoCoverage := intCreate("int-coverage-off", "req-domain-default-3", `,"coverage_enabled":false`)
	if intNoCoverage.CoverageEnabled || intNoCoverage.DomainCoverageEnabled {
		t.Fatalf("integration coverage-off flags = (%v,%v), want (false,false)", intNoCoverage.CoverageEnabled, intNoCoverage.DomainCoverageEnabled)
	}

	// 7. spawn_task tool defaults ON and honors explicit false.
	spawnTool := s.toolSpawnTask()
	spawnFresh, err := spawnTool.Call(context.Background(), json.RawMessage(`{"description":"spawn-default-domain","goal":"g"}`), nil)
	if err != nil || spawnFresh.IsError {
		t.Fatalf("spawn_task default failed: err=%v res=%s", err, spawnFresh.Flatten())
	}
	var spawnedDefaultID string
	fmt.Sscanf(spawnFresh.Flatten(), "task created: %s", &spawnedDefaultID)
	if task, ok := s.m.Task(spawnedDefaultID); !ok || !task.EffectiveDomainCoverage() {
		t.Fatalf("spawn_task default must enable domain coverage: ok=%v task=%+v", ok, task)
	}
	spawnOff, err := spawnTool.Call(context.Background(), json.RawMessage(`{"description":"spawn-domain-off","goal":"g","domain_coverage_enabled":false}`), nil)
	if err != nil || spawnOff.IsError {
		t.Fatalf("spawn_task explicit false failed: err=%v res=%s", err, spawnOff.Flatten())
	}
	var spawnedOffID string
	fmt.Sscanf(spawnOff.Flatten(), "task created: %s", &spawnedOffID)
	if task, ok := s.m.Task(spawnedOffID); !ok || task.DomainCoverageEnabled || task.EffectiveDomainCoverage() {
		t.Fatalf("spawn_task explicit false must disable domain coverage: ok=%v task=%+v", ok, task)
	}
}
