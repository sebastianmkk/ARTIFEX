package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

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
	if _, err := pg.Exec(`DELETE FROM tools WHERE key='list_coverage_gaps'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM settings WHERE key='domain_coverage_tools_v1'`); err != nil {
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

	// list_coverage_gaps must now be seeded and bound to planner/mainagent.
	gapTool, _ := pg.GetTool("list_coverage_gaps")
	if gapTool == nil || !gapTool.Enabled || !contains(gapTool.Agents, "planner") {
		t.Fatalf("list_coverage_gaps not properly seeded: %+v", gapTool)
	}

	// Runtime ToolResolve + AugmentTools with DomainCoverageEnabled=false strips coverage & list_coverage_gaps.
	ts := agent.NewToolSet(nil, "planner")
	base := []actool.CoreTool{ts.AddHintTool(), ts.GraphOverviewTool()}
	_ = base
	offCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{DomainCoverageEnabled: false})
	offTools, _, cleanup := agent.AugmentTools(offCtx, "planner", ts.PlannerTools())
	defer cleanup()
	for _, tl := range offTools {
		if tl.Name() == "list_coverage_gaps" {
			t.Fatal("flag-off planner must not receive list_coverage_gaps")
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
