package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/sebastianmkk/artifex/db"
)

func TestDomainCoverageAssetsAndDetailAPI(t *testing.T) {
	s := keyTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.ctx = ctx
	h := s.Handler()
	jwtToken := mintTestAdminJWT(t, s.jwtKey)

	createTask := func(name string, cov, dom bool) TaskDTO {
		body := fmt.Sprintf(`{"name":%q,"description":"d","goal":"g","coverage_enabled":%v,"domain_coverage_enabled":%v}`, name, cov, dom)
		rec := keyRequest(t, h, "POST", "/api/tasks", jwtToken, body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s got %d: %s", name, rec.Code, rec.Body.String())
		}
		var dto TaskDTO
		_ = json.Unmarshal(rec.Body.Bytes(), &dto)
		return dto
	}

	tOff := createTask("assets-api-off", true, false)
	tOn := createTask("assets-api-on", true, true)
	tidOn, _ := strconv.ParseInt(tOn.ID, 10, 64)
	taskOn, _ := s.m.Task(tOn.ID)

	as := s.m.Assets()
	suffix := fmt.Sprintf("aapi-%d.test", time.Now().UnixNano())
	if _, err := as.AddAgentScope(tidOn, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}

	// Seed 28 endpoints (>20 assets) so per_state_limit=10 exercises bounded pagination.
	epIDs := make([]int64, 28)
	for i := 0; i < len(epIDs); i++ {
		if err := s.m.pg.QueryRow(
			`INSERT INTO assets(type, domain, root_domain, url, method) VALUES ('endpoint', $1, $1, $2, 'GET') RETURNING id`,
			suffix, fmt.Sprintf("https://%s/ep/%02d", suffix, i),
		).Scan(&epIDs[i]); err != nil {
			t.Fatal(err)
		}
	}

	// Mark epIDs[0] partial (1 covered out of 8) and epIDs[1] in_flight.
	fact0, err := taskOn.Store.AddNode(db.KindFact, map[string]any{"summary": "auth tested", "evidence": "401", "confidence": "observed"}, 5, "confirmed", "worker", []int64{epIDs[0]})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertCoverageClaim(db.CoverageClaimInput{
		TaskID: tidOn, AssetID: epIDs[0], Domain: "authentication", Status: db.CoverageStatusCovered,
		Outcome: db.CoverageOutcomeNoIssue, EvidenceNodeID: &fact0,
		Method: "GET /ep/00 unauthenticated", Source: db.CoverageSourceWorker, EvidenceText: "401", Confidence: "observed",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := taskOn.Store.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: tidOn, ExplorationID: taskOn.ExpID, Summary: "check xss on ep01",
		CoverageTargets: []db.CoverageTarget{{AssetID: epIDs[1], Domain: "xss"}},
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Flag-off task returns enabled:false on both endpoints without error.
	if rec := keyRequest(t, h, "GET", "/api/tasks/"+tOff.ID+"/coverage/assets?per_state_limit=24", jwtToken, ""); rec.Code != 200 {
		t.Fatalf("flag-off assets got %d: %s", rec.Code, rec.Body.String())
	} else {
		var p db.AssetCoverageSummaryPage
		_ = json.Unmarshal(rec.Body.Bytes(), &p)
		if p.Enabled || len(p.Assets) != 0 {
			t.Fatalf("flag-off assets expected enabled=false: %+v", p)
		}
	}
	if rec := keyRequest(t, h, "GET", fmt.Sprintf("/api/tasks/%s/coverage/assets/%d", tOff.ID, epIDs[0]), jwtToken, ""); rec.Code != 200 {
		t.Fatalf("flag-off detail got %d: %s", rec.Code, rec.Body.String())
	} else {
		var d db.AssetCoverageDetail
		_ = json.Unmarshal(rec.Body.Bytes(), &d)
		if d.Enabled || d.InScope {
			t.Fatalf("flag-off detail expected enabled=false: %+v", d)
		}
	}

	// 2. Auth and API key scope checks.
	if rec := keyRequest(t, h, "GET", "/api/tasks/"+tOn.ID+"/coverage/assets", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated assets expected 401, got %d", rec.Code)
	}
	mcpKey := createTestAPIKey(t, h, jwtToken, "mcp-assets", []string{scopeMCPRead})
	tasksReadKey := createTestAPIKey(t, h, jwtToken, "tr-assets", []string{scopeTasksRead})
	if rec := keyRequest(t, h, "GET", "/api/tasks/"+tOn.ID+"/coverage/assets?per_state_limit=10", mcpKey, ""); rec.Code != 200 {
		t.Fatalf("mcp:read assets expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := keyRequest(t, h, "GET", fmt.Sprintf("/api/tasks/%s/coverage/assets/%d", tOn.ID, epIDs[0]), mcpKey, ""); rec.Code != 200 {
		t.Fatalf("mcp:read detail expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := keyRequest(t, h, "GET", "/api/tasks/"+tOn.ID+"/coverage/assets", tasksReadKey, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("tasks:read assets expected 403, got %d", rec.Code)
	}
	if rec := keyRequest(t, h, "GET", fmt.Sprintf("/api/tasks/%s/coverage/assets/%d", tOn.ID, epIDs[0]), tasksReadKey, ""); rec.Code != http.StatusForbidden {
		t.Fatalf("tasks:read detail expected 403, got %d", rec.Code)
	}

	// 3. Invalid filter / path parameter checks -> 400; missing task -> 404.
	for _, q := range []string{"?state=bogus", "?per_state_limit=0", "?per_state_limit=abc", "?state=partial&per_state_limit=10", "?page=0", "?page_size=0"} {
		if rec := keyRequest(t, h, "GET", "/api/tasks/"+tOn.ID+"/coverage/assets"+q, jwtToken, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d: %s", q, rec.Code, rec.Body.String())
		}
	}
	if rec := keyRequest(t, h, "GET", "/api/tasks/"+tOn.ID+"/coverage/assets/notanid", jwtToken, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad assetId, got %d", rec.Code)
	}
	if rec := keyRequest(t, h, "GET", "/api/tasks/99999999/coverage/assets", jwtToken, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown task, got %d", rec.Code)
	}

	// 4. per_state_limit clamping & exact counts across all 28 assets.
	clampRec := keyRequest(t, h, "GET", "/api/tasks/"+tOn.ID+"/coverage/assets?per_state_limit=999", jwtToken, "")
	if clampRec.Code != 200 {
		t.Fatalf("clamped per_state_limit failed: %d %s", clampRec.Code, clampRec.Body.String())
	}
	var clamped db.AssetCoverageSummaryPage
	_ = json.Unmarshal(clampRec.Body.Bytes(), &clamped)
	if clamped.PerStateLimit != db.MaxAPICoveragePerStateLimit || clamped.TotalAssets != 28 || len(clamped.Assets) != 28 {
		t.Fatalf("unexpected clamped response: limit=%d total=%d len=%d", clamped.PerStateLimit, clamped.TotalAssets, len(clamped.Assets))
	}

	// 5. Bounded per_state_limit=10 + state=untested page 2 + detail parity.
	rec1 := keyRequest(t, h, "GET", "/api/tasks/"+tOn.ID+"/coverage/assets?per_state_limit=10", jwtToken, "")
	if rec1.Code != 200 {
		t.Fatalf("per_state_limit=10 got %d: %s", rec1.Code, rec1.Body.String())
	}
	var p1 db.AssetCoverageSummaryPage
	_ = json.Unmarshal(rec1.Body.Bytes(), &p1)
	if !p1.Enabled || p1.TotalAssets != 28 || !p1.StateHasMore["untested"] {
		t.Fatalf("unexpected p1: %+v", p1)
	}

	rec2 := keyRequest(t, h, "GET", "/api/tasks/"+tOn.ID+"/coverage/assets?state=untested&page=2&page_size=10", jwtToken, "")
	if rec2.Code != 200 {
		t.Fatalf("untested page 2 got %d: %s", rec2.Code, rec2.Body.String())
	}
	var p2 db.AssetCoverageSummaryPage
	_ = json.Unmarshal(rec2.Body.Bytes(), &p2)
	if p2.Total != 26 || len(p2.Assets) != 10 || !p2.HasMore {
		t.Fatalf("unexpected untested page 2: total=%d len=%d has_more=%v", p2.Total, len(p2.Assets), p2.HasMore)
	}

	detRec := keyRequest(t, h, "GET", fmt.Sprintf("/api/tasks/%s/coverage/assets/%d", tOn.ID, epIDs[0]), jwtToken, "")
	if detRec.Code != 200 {
		t.Fatalf("detail ep0 got %d: %s", detRec.Code, detRec.Body.String())
	}
	var det db.AssetCoverageDetail
	_ = json.Unmarshal(detRec.Body.Bytes(), &det)
	if !det.Enabled || !det.InScope || det.Summary == nil || det.Summary.State != "partial" ||
		det.Summary.CoveredCount != 1 || det.Summary.Denominator != 8 || len(det.Domains) != 8 {
		t.Fatalf("unexpected detail for ep0: %+v", det)
	}
}
