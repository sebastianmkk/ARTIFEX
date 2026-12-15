package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/sebastianmkk/artifex/db"
	"github.com/sebastianmkk/artifex/locale"
)

func boolRef(v bool) *bool { return &v }

func TestDomainCoveragePromptBlocksAndSchemaStripping(t *testing.T) {
	// Verify code-owned prompt blocks are neutral/actionable with zero rejection wording.
	forbidden := []string{"do not ", "don't ", "never ", "cannot ", "can't ", "must not ", "reject ", "forbid ", "prohibit ", "refuse "}
	for name, block := range map[string]string{
		"planner": CoveragePlanningBlock(locale.En),
		"worker":  WorkerCoverageBlock(locale.En),
	} {
		lower := strings.ToLower(block)
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Fatalf("%s coverage block contains disallowed rejection wording %q:\n%s", name, bad, block)
			}
		}
	}

	// Verify code-owned prompt block appends cleanly even when DB PromptOverride returns a customized prompt.
	oldOverride := PromptOverride
	PromptOverride = func(key string) (string, bool) {
		if key == "worker" {
			return "CUSTOM DB PROMPT FOR worker {{.Now}}", true
		}
		return "CUSTOM DB PROMPT FOR " + key + " {{.Goal}}", true
	}
	t.Cleanup(func() { PromptOverride = oldOverride })

	pSys := plannerSystem("Test Goal", "/tmp", "/tmp", locale.En) + CoveragePlanningBlock(locale.En)
	if !strings.Contains(pSys, "CUSTOM DB PROMPT FOR planner Test Goal") || !strings.Contains(pSys, "Coverage-driven planning") {
		t.Fatalf("planner prompt did not combine custom DB prompt + code-owned block: %s", pSys)
	}
	wSys := workerSystem("", "", "/tmp", "/tmp", locale.En) + WorkerCoverageBlock(locale.En)
	if !strings.Contains(wSys, "CUSTOM DB PROMPT FOR worker") || !strings.Contains(wSys, "Domain coverage recording") {
		t.Fatalf("worker prompt did not combine custom DB prompt + code-owned block: %s", wSys)
	}

	// Verify post-ToolResolve conditional schema stripping for flag-off vs flag-on.
	oldResolve, oldAug := ToolResolve, ToolAugment
	t.Cleanup(func() { ToolResolve, ToolAugment = oldResolve, oldAug })
	ToolAugment = nil
	ToolResolve = func(_ context.Context, _ string, base []actool.CoreTool) []actool.CoreTool { return base }

	ts := NewToolSet(nil, "planner", locale.En)
	base := []actool.CoreTool{ts.recordFact(), ts.addIntent(), ts.listCoverageGaps(), ts.approveCoverageClaim()}

	// Workers must never receive approve_coverage_claim; planner and mainagent do.
	for _, wtool := range ts.WorkerTools() {
		if wtool.Name() == "approve_coverage_claim" {
			t.Fatal("WorkerTools must not expose approve_coverage_claim")
		}
	}
	hasTool := func(list []actool.CoreTool, name string) bool {
		for _, item := range list {
			if item.Name() == name {
				return true
			}
		}
		return false
	}
	if !hasTool(ts.PlannerTools(), "approve_coverage_claim") || !hasTool(ts.MainAgentTools(), "approve_coverage_claim") {
		t.Fatal("planner and mainagent must expose approve_coverage_claim")
	}

	offCtx := WithRunInfo(context.Background(), RunInfo{DomainCoverageEnabled: false})
	offTools, _, offCleanup := AugmentTools(offCtx, "planner", base)
	defer offCleanup()
	for _, tool := range offTools {
		if tool.Name() == "list_coverage_gaps" || tool.Name() == "approve_coverage_claim" {
			t.Fatalf("%s must be stripped when DomainCoverageEnabled=false", tool.Name())
		}
		if tool.Name() == "record_fact" || tool.Name() == "add_intent" {
			props, _ := tool.InputSchema()["properties"].(map[string]any)
			if _, ok := props["coverage"]; ok {
				t.Fatalf("%s top-level coverage property leaked when DomainCoverageEnabled=false", tool.Name())
			}
			arrKey := "facts"
			if tool.Name() == "add_intent" {
				arrKey = "intents"
			}
			if arr, ok := props[arrKey].(map[string]any); ok {
				if items, ok := arr["items"].(map[string]any); ok {
					if itemProps, ok := items["properties"].(map[string]any); ok {
						if _, leaked := itemProps["coverage"]; leaked {
							t.Fatalf("%s.%s.items.properties.coverage leaked when DomainCoverageEnabled=false", tool.Name(), arrKey)
						}
					}
				}
			}
		}
	}

	onCtx := WithRunInfo(context.Background(), RunInfo{DomainCoverageEnabled: true})
	onTools, _, onCleanup := AugmentTools(onCtx, "planner", base)
	defer onCleanup()
	found := map[string]bool{}
	for _, tool := range onTools {
		found[tool.Name()] = true
		if tool.Name() == "record_fact" || tool.Name() == "add_intent" {
			props, _ := tool.InputSchema()["properties"].(map[string]any)
			if _, ok := props["coverage"]; !ok {
				t.Fatalf("%s missing coverage property when DomainCoverageEnabled=true", tool.Name())
			}
		}
	}
	if !found["list_coverage_gaps"] || !found["approve_coverage_claim"] {
		t.Fatalf("domain coverage tools missing when DomainCoverageEnabled=true: %+v", found)
	}
}

func TestAgentDomainCoverageToolsEndToEnd(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	suffix := fmt.Sprintf("agcov-%d.test", time.Now().UnixNano())
	task, err := d.CreateTaskWithOptions("agent cov", "test coverage loop", db.TaskCreateOptions{
		CoverageEnabled:       boolRef(true),
		DomainCoverageEnabled: boolRef(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	as := d.Assets()
	if _, err := as.AddAgentScope(task.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	var epID int64
	if err := d.QueryRow(`INSERT INTO assets(type, domain, root_domain, url, method) VALUES ('endpoint', $1, $1, $2, 'POST') RETURNING id`, suffix, "https://"+suffix+"/login").Scan(&epID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, epID) })

	es := d.Exploration(task.ExplorationID)
	planner := NewToolSet(es, "planner", locale.En)
	planner.SetAssetStore(as, as.Companies())
	planner.SetTaskID(task.ID)
	planner.SetCoverageEnabled(true)
	planner.SetDomainCoverageEnabled(true)
	planner.SetRole(db.CoverageSourcePlanner)
	planner.SetMaxCoverageIntentsPerRound(2)

	// 1. graph_overview exposes compact coverage.domains + top_gaps.
	ov := planner.graphOverviewData()
	covObj, _ := ov["coverage"].(map[string]any)
	domObj, _ := covObj["domains"].(map[string]any)
	if domObj == nil || domObj["applicable"] != 8 || domObj["untested"] != 8 {
		t.Fatalf("unexpected graph_overview.coverage.domains: %+v", domObj)
	}

	// 2. add_intent reserves pairs, enforces per-intent cap and per-round cap, leaves unscheduled gaps in backlog.
	addTool := planner.addIntent()
	res, err := addTool.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"summary": "Test auth and xss",
		"coverage": [
			{"asset_id": %d, "domain": "authentication"},
			{"asset_id": %d, "domain": "xss"}
		]
	}`, epID, epID)), nil)
	if err != nil || res.IsError {
		t.Fatalf("add_intent failed: err=%v res=%s", err, res.Flatten())
	}
	var intent1ID int64
	fmt.Sscanf(res.Flatten(), "intent created: %d", &intent1ID)
	if intent1ID <= 0 {
		t.Fatalf("expected intent id, got %q", res.Flatten())
	}

	// Batch add_intent: item 0 duplicates reserved xss (must fail), item 1 reserves injection (succeeds, hits per-round cap=2),
	// item 2 hits per-round cap (must fail and stay in backlog!).
	batchRes, err := addTool.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"intents": [
			{"summary": "dup xss", "coverage": [{"asset_id": %d, "domain": "xss"}]},
			{"summary": "test sqli", "coverage": [{"asset_id": %d, "domain": "injection"}]},
			{"summary": "over round cap", "coverage": [{"asset_id": %d, "domain": "ssrf"}]}
		]
	}`, epID, epID, epID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	var batchOut struct {
		IDs    []int64           `json:"ids"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(batchRes.Flatten()), &batchOut); err != nil {
		t.Fatalf("unmarshal batch add_intent: %v raw=%s", err, batchRes.Flatten())
	}
	if len(batchOut.IDs) != 3 || batchOut.IDs[0] != 0 || batchOut.IDs[1] <= 0 || batchOut.IDs[2] != 0 {
		t.Fatalf("unexpected batch add_intent result: %+v", batchOut)
	}

	// 3. list_coverage_gaps excludes the 3 reserved pairs (authentication, xss, injection) and reports in_flight=3!
	gapsRes := callReadJSON(t, planner.listCoverageGaps(), `{"limit": 20}`).(map[string]any)
	gapsList := gapsRes["gaps"].([]any)
	if len(gapsList) != 5 || int(gapsRes["in_flight"].(float64)) != 3 || gapsRes["reason"] != db.CoverageReasonGapsAvailable {
		t.Fatalf("expected 5 unreserved gaps and in_flight=3, got %+v", gapsRes)
	}

	// 4. Worker record_fact (mixed-validity batch): item 0 valid covered/no_issue, item 1 invalid (domain outside intent coverage_targets).
	worker := NewToolSet(es, "work#1", locale.En)
	worker.SetAssetStore(as, as.Companies())
	worker.SetTaskID(task.ID)
	worker.SetCoverageEnabled(true)
	worker.SetDomainCoverageEnabled(true)
	worker.SetRole(db.CoverageSourceWorker)
	worker.SetOwnerNode(intent1ID)

	factBatchRes, err := worker.recordFact().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"intent_id": %d,
		"facts": [
			{
				"summary": "Login rejects forged creds",
				"evidence": "POST /login -> 401 Invalid credentials",
				"confidence": "observed",
				"asset_ids": [%d],
				"coverage": [{
					"asset_id": %d,
					"domain": "authentication",
					"status": "covered",
					"outcome": "no_issue",
					"method": "POST /login with invalid creds and empty token"
				}]
			},
			{
				"summary": "Tried ssrf outside mandate",
				"evidence": "curl ssrf -> 400",
				"confidence": "observed",
				"asset_ids": [%d],
				"coverage": [{
					"asset_id": %d,
					"domain": "ssrf",
					"status": "covered",
					"outcome": "no_issue",
					"method": "POST /login url=http://127.0.0.1"
				}]
			}
		]
	}`, intent1ID, epID, epID, epID, epID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	var factOut struct {
		IDs    []int64           `json:"ids"`
		Errors map[string]string `json:"errors"`
	}
	if err := json.Unmarshal([]byte(factBatchRes.Flatten()), &factOut); err != nil {
		t.Fatalf("decode fact batch: %v raw=%s", err, factBatchRes.Flatten())
	}
	if len(factOut.IDs) != 2 || factOut.IDs[0] <= 0 || factOut.IDs[1] != 0 || worker.Writes().Facts != 1 {
		t.Fatalf("mixed fact batch expected [>0, 0] and Writes.Facts=1, got %+v writes=%+v", factOut, worker.Writes())
	}

	// 5. Disabled mode (domain_coverage_enabled=false): hides list_coverage_gaps, omits graph_overview.coverage.domains,
	// and writes ZERO coverage claims even if a stray coverage array is supplied!
	offTask, err := d.CreateTaskWithOptions("agent cov off", "off", db.TaskCreateOptions{
		CoverageEnabled:       boolRef(true),
		DomainCoverageEnabled: boolRef(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(offTask.ID) })
	if as.DomainCoverageEnabled(offTask.ID) {
		t.Fatal("explicit domain_coverage_enabled=false must stay effectively disabled")
	}
	if _, err := as.AddAgentScope(offTask.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	offPlanner := NewToolSet(d.Exploration(offTask.ExplorationID), "planner", locale.En)
	offPlanner.SetAssetStore(as, as.Companies())
	offPlanner.SetTaskID(offTask.ID)
	offPlanner.SetCoverageEnabled(true)
	offPlanner.SetDomainCoverageEnabled(as.DomainCoverageEnabled(offTask.ID))
	for _, tool := range offPlanner.DropCoverageTools(offPlanner.PlannerTools()) {
		if tool.Name() == "list_coverage_gaps" {
			t.Fatal("DropCoverageTools must drop list_coverage_gaps when domain coverage is off")
		}
	}
	offOv := offPlanner.graphOverviewData()
	if cov, ok := offOv["coverage"].(map[string]any); ok {
		if _, hasDomains := cov["domains"]; hasDomains {
			t.Fatal("graph_overview.coverage must omit domains when domain coverage is off")
		}
	}
	offWorker := NewToolSet(d.Exploration(offTask.ExplorationID), "work#off", locale.En)
	offWorker.SetAssetStore(as, as.Companies())
	offWorker.SetTaskID(offTask.ID)
	offWorker.SetCoverageEnabled(true)
	offWorker.SetDomainCoverageEnabled(as.DomainCoverageEnabled(offTask.ID))
	offRes, err := offWorker.recordFact().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"summary": "stray coverage while off",
		"evidence": "200 OK",
		"confidence": "observed",
		"asset_ids": [%d],
		"coverage": [{"asset_id": %d, "domain": "xss", "status": "covered", "outcome": "no_issue", "method": "curl payload"}]
	}`, epID, epID)), nil)
	if err != nil || offRes.IsError {
		t.Fatalf("flag-off record_fact should succeed cleanly: err=%v res=%s", err, offRes.Flatten())
	}
	var offClaims int
	_ = d.QueryRow(`SELECT count(*) FROM coverage_claims WHERE task_id=$1`, offTask.ID).Scan(&offClaims)
	if offClaims != 0 {
		t.Fatalf("flag-off record_fact created %d hidden claims, want 0", offClaims)
	}

	// 6. Both FindingRecorder paths: failing recorder must NOT bump Writes().Findings or call notifyFinding!
	notified := false
	worker.SetNotifyFinding(func(int64, string) { notified = true })
	worker.SetFindingRecorder(failingRecorderStub{err: errors.New("simulated recorder rollback")})
	fRes, err := worker.addFinding().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"vulnclass": "sqli", "severity": "high", "summary": "sqli test", "evidence": "err", "intent_id": %d, "asset_ids": [%d]
	}`, intent1ID, epID)), nil)
	if err != nil || !fRes.IsError {
		t.Fatalf("expected error result on failing recorder, got err=%v res=%s", err, fRes.Flatten())
	}
	if worker.Writes().Findings != 0 || notified {
		t.Fatalf("rolled-back finding must not bump writes or notify: writes=%+v notified=%v", worker.Writes(), notified)
	}

	// 7. Bounded approve_coverage_claim flow: worker proposes N/A -> surfaced in graph_overview & list_coverage_gaps ->
	// worker/disabled/weak calls rejected -> planner & mainagent approve -> denominator drops & gap disappears!
	naIntentID, err := es.CreateIntentWithCoverage(db.CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "check logic and file surface",
		CoverageTargets: []db.CoverageTarget{
			{AssetID: epID, Domain: "business_logic"},
			{AssetID: epID, Domain: "file_deserialization"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	worker.SetOwnerNode(naIntentID)
	naFactRes, err := worker.recordFact().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"intent_id": %d,
		"summary": "Login endpoint accepts JSON credentials only",
		"evidence": "POST /login Content-Type application/json -> 401; no upload or multi-step flow",
		"confidence": "observed",
		"asset_ids": [%d],
		"coverage": [
			{"asset_id": %d, "domain": "business_logic", "status": "not_applicable", "reason": "single-step stateless login check"},
			{"asset_id": %d, "domain": "file_deserialization", "status": "not_applicable", "reason": "no file upload or binary deserialization"}
		]
	}`, naIntentID, epID, epID, epID)), nil)
	if err != nil || naFactRes.IsError {
		t.Fatalf("worker N/A proposal failed: err=%v res=%s", err, naFactRes.Flatten())
	}
	if err := es.SetIntentState(naIntentID, "done"); err != nil {
		t.Fatal(err)
	}

	ovPending := planner.graphOverviewData()
	domPending := ovPending["coverage"].(map[string]any)["domains"].(map[string]any)
	if domPending["pending_not_applicable"] != 2 || domPending["not_applicable"] != 0 {
		t.Fatalf("expected pending_not_applicable=2 not_applicable=0, got %+v", domPending)
	}
	pendingClaims, _ := domPending["pending_na_claims"].([]map[string]any)
	if len(pendingClaims) != 2 {
		t.Fatalf("expected 2 pending_na_claims in graph_overview, got %+v", domPending["pending_na_claims"])
	}
	var blClaimID int64
	for _, item := range pendingClaims {
		if item["domain"] == "business_logic" {
			blClaimID = item["claim_id"].(int64)
		}
	}
	if blClaimID <= 0 {
		t.Fatalf("missing business_logic claim_id in pending_na_claims: %+v", pendingClaims)
	}

	// Worker cannot call approve_coverage_claim even directly; weak rationale and disabled flag are rejected.
	if wRes, err := worker.approveCoverageClaim().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"claim_id":%d,"reason":"worker self approve attempt"}`, blClaimID)), nil); err != nil || !wRes.IsError {
		t.Fatalf("worker approve_coverage_claim must fail: err=%v res=%s", err, wRes.Flatten())
	}
	if weakRes, err := planner.approveCoverageClaim().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"claim_id":%d,"reason":"ok"}`, blClaimID)), nil); err != nil || !weakRes.IsError {
		t.Fatalf("weak approval reason must fail: err=%v res=%s", err, weakRes.Flatten())
	}
	if offApprRes, err := offPlanner.approveCoverageClaim().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"claim_id":%d,"reason":"disabled task check"}`, blClaimID)), nil); err != nil || !offApprRes.IsError {
		t.Fatalf("disabled flag approve_coverage_claim must fail: err=%v res=%s", err, offApprRes.Flatten())
	}
	for _, tool := range offPlanner.DropCoverageTools(offPlanner.PlannerTools()) {
		if tool.Name() == "approve_coverage_claim" {
			t.Fatal("DropCoverageTools must drop approve_coverage_claim when domain coverage is off")
		}
	}

	// Planner approves business_logic by claim_id.
	apprRes, err := planner.approveCoverageClaim().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"claim_id": %d,
		"reason": "Evidence confirms single-step JSON login with no multi-step workflow"
	}`, blClaimID)), nil)
	if err != nil || apprRes.IsError {
		t.Fatalf("planner approve_coverage_claim failed: err=%v res=%s", err, apprRes.Flatten())
	}
	var apprClaim db.CoverageClaimRecord
	if err := json.Unmarshal([]byte(apprRes.Flatten()), &apprClaim); err != nil {
		t.Fatalf("decode approved claim: %v raw=%s", err, apprRes.Flatten())
	}
	if apprClaim.Status != db.CoverageStatusNotApplicable || apprClaim.ApprovalState != db.CoverageApprovalApproved ||
		apprClaim.ApprovedBy != "planner" || apprClaim.EvidenceNodeID == nil || len(apprClaim.EvidenceHistory) != 1 {
		t.Fatalf("unexpected planner approved claim: %+v", apprClaim)
	}
	// Duplicate approval must fail.
	if dupRes, err := planner.approveCoverageClaim().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"claim_id":%d,"reason":"duplicate approval attempt"}`, blClaimID)), nil); err != nil || !dupRes.IsError {
		t.Fatalf("duplicate approval must fail: err=%v res=%s", err, dupRes.Flatten())
	}

	// MainAgent approves file_deserialization by (asset_id, domain).
	mainAgent := NewToolSet(es, "human", locale.En)
	mainAgent.SetAssetStore(as, as.Companies())
	mainAgent.SetTaskID(task.ID)
	mainAgent.SetCoverageEnabled(true)
	mainAgent.SetDomainCoverageEnabled(true)
	mainAgent.SetRole(db.CoverageSourceHuman)
	mainApprRes, err := mainAgent.approveCoverageClaim().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"asset_id": %d,
		"domain": "file_deserialization",
		"reason": "Verified login accepts only flat JSON credentials without upload or deserialization"
	}`, epID)), nil)
	if err != nil || mainApprRes.IsError {
		t.Fatalf("mainagent approve_coverage_claim failed: err=%v res=%s", err, mainApprRes.Flatten())
	}
	var mainClaim db.CoverageClaimRecord
	_ = json.Unmarshal([]byte(mainApprRes.Flatten()), &mainClaim)
	if mainClaim.ApprovedBy != "human" || mainClaim.ApprovalState != db.CoverageApprovalApproved {
		t.Fatalf("unexpected mainagent approved claim: %+v", mainClaim)
	}

	// Both approved N/A pairs reduce denominator and disappear from list_coverage_gaps and pending_na_claims.
	ovAfter := planner.graphOverviewData()
	domAfter := ovAfter["coverage"].(map[string]any)["domains"].(map[string]any)
	if domAfter["not_applicable"] != 2 || domAfter["pending_not_applicable"] != 0 {
		t.Fatalf("expected not_applicable=2 pending=0 after approvals, got %+v", domAfter)
	}
	if _, stillPending := domAfter["pending_na_claims"]; stillPending {
		t.Fatalf("pending_na_claims should be omitted once all N/A claims are approved: %+v", domAfter["pending_na_claims"])
	}
	gapsAfter := callReadJSON(t, planner.listCoverageGaps(), `{"limit": 20}`).(map[string]any)["gaps"].([]any)
	for _, raw := range gapsAfter {
		g := raw.(map[string]any)
		if g["domain"] == "business_logic" || g["domain"] == "file_deserialization" {
			t.Fatalf("approved N/A domain leaked back into list_coverage_gaps: %+v", g)
		}
	}

	// 8. Worker re-proposing N/A via record_fact after approval keeps the approval, the denominator and versioned history.
	businessClaim := func() db.CoverageClaimRecord {
		t.Helper()
		page, err := as.ListCoverageClaims(task.ID, db.CoverageClaimFilter{Domain: "business_logic"})
		if err != nil {
			t.Fatalf("list business_logic claims: %v", err)
		}
		for _, c := range page.Claims {
			if c.AssetID == epID && c.Domain == "business_logic" && !c.Inherited {
				return c
			}
		}
		t.Fatalf("business_logic claim for asset %d not found: %+v", epID, page.Claims)
		return db.CoverageClaimRecord{}
	}
	approvedBefore := businessClaim()
	if approvedBefore.ApprovalState != db.CoverageApprovalApproved || approvedBefore.EvidenceNodeID == nil || len(approvedBefore.EvidenceHistory) != 1 {
		t.Fatalf("unexpected pre-reproposal claim: %+v", approvedBefore)
	}
	reproRes, err := worker.recordFact().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{
		"intent_id": %d,
		"summary": "Login endpoint re-checked after approval",
		"evidence": "POST /login with multipart body -> 415 unsupported media type",
		"confidence": "observed",
		"asset_ids": [%d],
		"coverage": [{
			"asset_id": %d,
			"domain": "business_logic",
			"status": "not_applicable",
			"reason": "re-checked after approval: still no multi-step workflow"
		}]
	}`, naIntentID, epID, epID)), nil)
	if err != nil || reproRes.IsError {
		t.Fatalf("worker re-proposal after approval failed: err=%v res=%s", err, reproRes.Flatten())
	}
	approvedAfter := businessClaim()
	if approvedAfter.ApprovalState != db.CoverageApprovalApproved || approvedAfter.ApprovedBy != "planner" || approvedAfter.ApprovedAt == nil {
		t.Fatalf("re-proposal must preserve the approved state: %+v", approvedAfter)
	}
	if approvedAfter.EvidenceNodeID == nil || *approvedAfter.EvidenceNodeID != *approvedBefore.EvidenceNodeID {
		t.Fatalf("re-proposal must preserve the approved evidence node: before=%+v after=%+v", approvedBefore.EvidenceNodeID, approvedAfter.EvidenceNodeID)
	}
	if len(approvedAfter.EvidenceHistory) != len(approvedBefore.EvidenceHistory)+1 {
		t.Fatalf("re-proposal must append exactly one history entry: %+v", approvedAfter.EvidenceHistory)
	}
	if first := approvedAfter.EvidenceHistory[0]; first.Action != "proposed" || first.ApprovalState != db.CoverageApprovalPending {
		t.Fatalf("original proposal history entry lost its action/approval state: %+v", first)
	}
	lastEntry := approvedAfter.EvidenceHistory[len(approvedAfter.EvidenceHistory)-1]
	if lastEntry.Action != "reproposal_while_approved" || lastEntry.Status != db.CoverageStatusNotApplicable ||
		lastEntry.Reason != "re-checked after approval: still no multi-step workflow" || lastEntry.ApprovalState != db.CoverageApprovalPending {
		t.Fatalf("unexpected re-proposal history entry: %+v", lastEntry)
	}
	domRepro := planner.graphOverviewData()["coverage"].(map[string]any)["domains"].(map[string]any)
	if domRepro["not_applicable"] != 2 || domRepro["pending_not_applicable"] != 0 {
		t.Fatalf("re-proposal must not change the denominator: %+v", domRepro)
	}
}

type failingRecorderStub struct{ err error }

func (f failingRecorderStub) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, f.err
}
