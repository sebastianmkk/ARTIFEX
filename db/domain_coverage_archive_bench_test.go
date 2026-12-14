package db

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestDomainCoverageArchiveRestoreRemapAndDeletion(t *testing.T) {
	d := openDomainCovTestDB(t)
	as := d.Assets()
	suffix := fmt.Sprintf("arch-%d.test", time.Now().UnixNano())
	task := mustCreateDomainCovTask(t, d, "archive-cov", true, true)
	otherTask := mustCreateDomainCovTask(t, d, "shared-holder", true, true)

	exclEp := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/exclusive", "", "", "POST", nil, nil, nil, nil, nil, "")
	sharedEp := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/shared", "", "", "GET", nil, nil, nil, nil, nil, "")
	if _, err := as.AddAgentScope(task.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(otherTask.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	// Mark sharedEp as owned by otherTask so archive keeps sharedEp alive while exclusive asset is compacted.
	if _, err := d.Exec(`UPDATE assets SET task_ids = array_append(task_ids, $1) WHERE id=$2`, otherTask.ID, sharedEp); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE assets SET task_ids = array_append(task_ids, $1) WHERE id IN ($2,$3)`, task.ID, exclEp, sharedEp); err != nil {
		t.Fatal(err)
	}

	es := d.Exploration(task.ExplorationID)
	intentID, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "archive intent",
		CoverageTargets: []CoverageTarget{{AssetID: exclEp, Domain: "authentication"}, {AssetID: sharedEp, Domain: "xss"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := es.RecordFactWithCoverage(RecordFactWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentID, OwnerNodeID: intentID,
		Role: CoverageSourceWorker, Worker: "w1",
		Summary: "auth verified", Evidence: "POST /exclusive -> 401", Confidence: "observed", AssetIDs: []int64{exclEp},
		Claims: []FactCoverageClaimInput{{AssetID: exclEp, Domain: "authentication", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "POST /exclusive auth check"}},
	}); err != nil {
		t.Fatal(err)
	}

	// Pause task so it is eligible for archiving.
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	arch, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil || claimed.ID != arch.ID {
		t.Fatalf("ClaimTaskArchiveJob got %+v err=%v", claimed, err)
	}
	snap, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snap.FormatVersion != 4 {
		t.Fatalf("FormatVersion=%d, want 4", snap.FormatVersion)
	}
	if snap.DataCounts["coverage_claims"] != 1 || snap.DataCounts["coverage_reservations"] != 2 {
		t.Fatalf("unexpected archive coverage counts: %+v", snap.DataCounts)
	}
	if err := d.CompleteTaskArchive(arch.ID, snap, "/tmp/fake.tar.zst", "sha", 100, 50); err != nil {
		t.Fatal(err)
	}

	// Force asset ID collision before restore:
	// 1. Re-insert a DIFFERENT asset occupying exclEp's old ID (or recreate natural endpoint at a NEW ID).
	newNaturalEp := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/exclusive", "", "", "POST", nil, nil, nil, nil, nil, "")
	if newNaturalEp == exclEp {
		t.Fatalf("expected new natural asset ID distinct from old %d", exclEp)
	}

	// Queue and claim restore.
	if _, err := d.QueueTaskArchiveRestore(arch.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(arch.ID, snap, 0); err != nil {
		t.Fatalf("RestoreTaskArchive failed: %v", err)
	}
	if err := d.CompleteTaskArchiveRestore(arch.ID); err != nil {
		t.Fatal(err)
	}

	// Verify domain_coverage_enabled restored, claim & reservation asset_id remapped to newNaturalEp,
	// and nested intent payload.coverage_targets[].asset_id remapped to newNaturalEp!
	restoredTask, err := d.GetTask(task.ID)
	if err != nil || restoredTask == nil || !restoredTask.DomainCoverageEnabled {
		t.Fatalf("restored task lost domain_coverage_enabled: %+v err=%v", restoredTask, err)
	}
	var remappedClaimAsset, remappedResAsset int64
	if err := d.QueryRow(`SELECT asset_id FROM coverage_claims WHERE task_id=$1 AND domain='authentication'`, task.ID).Scan(&remappedClaimAsset); err != nil {
		t.Fatalf("restored claim missing: %v", err)
	}
	if err := d.QueryRow(`SELECT asset_id FROM coverage_reservations WHERE task_id=$1 AND domain='authentication'`, task.ID).Scan(&remappedResAsset); err != nil {
		t.Fatalf("restored reservation missing: %v", err)
	}
	if remappedClaimAsset != newNaturalEp || remappedResAsset != newNaturalEp {
		t.Fatalf("asset IDs not remapped: claim=%d res=%d want %d", remappedClaimAsset, remappedResAsset, newNaturalEp)
	}
	restoredIntent, err := d.Exploration(task.ExplorationID).GetNode(intentID)
	if err != nil || restoredIntent == nil {
		t.Fatalf("restored intent missing: %v", err)
	}
	var ipayload struct {
		CoverageTargets []CoverageTarget `json:"coverage_targets"`
	}
	_ = json.Unmarshal(restoredIntent.Payload, &ipayload)
	foundRemappedTarget := false
	for _, ct := range ipayload.CoverageTargets {
		if ct.Domain == "authentication" && ct.AssetID == newNaturalEp {
			foundRemappedTarget = true
		}
	}
	if !foundRemappedTarget {
		t.Fatalf("nested coverage_targets not remapped: %s", string(restoredIntent.Payload))
	}

	// Verify archive format version guard: v1..v4 supported, v5 rejected!
	for _, v := range []int{1, 2, 3, 4} {
		if !IsTaskArchiveFormatSupported(v) {
			t.Fatalf("expected archive version %d supported", v)
		}
	}
	if IsTaskArchiveFormatSupported(5) {
		t.Fatal("expected archive version 5 rejected")
	}

	// Verify legacy v3 archive restores with empty claims and domain_coverage_enabled=false!
	legacyTask := mustCreateDomainCovTask(t, d, "legacy-v3", true, false)
	if err := d.SetPaused(legacyTask.ID, true); err != nil {
		t.Fatal(err)
	}
	larch, err := d.QueueTaskArchive(legacyTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	lsnap, err := d.SnapshotTaskArchive(legacyTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(larch.ID, lsnap, "/tmp/legacy.tar.zst", "sha2", 10, 5); err != nil {
		t.Fatal(err)
	}
	// Strip v4 fields from snapshot to simulate a real v3 package.
	lsnap.FormatVersion = 3
	delete(lsnap.Tables, "coverage_claims")
	delete(lsnap.Tables, "coverage_reservations")
	var taskRows []map[string]any
	_ = json.Unmarshal(lsnap.Tables["tasks"], &taskRows)
	delete(taskRows[0], "domain_coverage_enabled")
	lsnap.Tables["tasks"], _ = json.Marshal(taskRows)

	if _, err := d.QueueTaskArchiveRestore(larch.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(larch.ID, lsnap, 0); err != nil {
		t.Fatalf("legacy v3 restore failed: %v", err)
	}
	if err := d.CompleteTaskArchiveRestore(larch.ID); err != nil {
		t.Fatal(err)
	}
	gotLegacy, _ := d.GetTask(legacyTask.ID)
	if gotLegacy == nil || gotLegacy.DomainCoverageEnabled {
		t.Fatalf("legacy v3 task should restore with domain_coverage_enabled=false: %+v", gotLegacy)
	}

	// Evidence node deletion cascades covered claim (ON DELETE CASCADE).
	var evNodeID int64
	if err := d.QueryRow(`SELECT evidence_node_id FROM coverage_claims WHERE task_id=$1 AND domain='authentication'`, task.ID).Scan(&evNodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, evNodeID); err != nil {
		t.Fatal(err)
	}
	var claimCnt int
	_ = d.QueryRow(`SELECT count(*) FROM coverage_claims WHERE task_id=$1 AND domain='authentication'`, task.ID).Scan(&claimCnt)
	if claimCnt != 0 {
		t.Fatalf("deleting evidence node must cascade covered claim, got %d", claimCnt)
	}

	// Hard delete task with deleteAssets=true deletes exclusive asset while retaining sharedEp owned by otherTask.
	if _, err := d.DeleteTaskCascade(task.ID, true, true); err != nil {
		t.Fatal(err)
	}
	var sharedStillExists bool
	_ = d.QueryRow(`SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1)`, sharedEp).Scan(&sharedStillExists)
	if !sharedStillExists {
		t.Fatal("shared asset should survive deletion of one task")
	}
}

func TestDomainCoverageBenchmark70kPairs(t *testing.T) {
	if os.Getenv("ARTIFEX_RUN_70K_BENCH") != "1" {
		t.Skip("set ARTIFEX_RUN_70K_BENCH=1 to run the 10k-endpoint (80k-pair) benchmark")
	}
	d := openDomainCovTestDB(t)
	as := d.Assets()
	suffix := fmt.Sprintf("bench-%d.test", time.Now().UnixNano())

	// Create 8 direct source tasks + 1 child task.
	sourceIDs := make([]int64, 0, 8)
	for i := 0; i < 8; i++ {
		src := mustCreateDomainCovTask(t, d, fmt.Sprintf("bench-src-%d", i), true, true)
		sourceIDs = append(sourceIDs, src.ID)
	}
	child := mustCreateDomainCovTask(t, d, "bench-child", true, true, sourceIDs...)
	if _, err := as.AddAgentScope(child.ID, "root_domain", suffix, "bench", "manual"); err != nil {
		t.Fatal(err)
	}
	for _, sid := range sourceIDs {
		if _, err := as.AddAgentScope(sid, "root_domain", suffix, "bench", "manual"); err != nil {
			t.Fatal(err)
		}
	}

	// Bulk-insert 10,000 endpoints (80,000 endpoint-domain pairs) + 100 HTTP services (900 pairs) + 100 subdomains (200 pairs).
	if _, err := d.Exec(`
INSERT INTO assets(type, domain, root_domain, url, method)
SELECT 'endpoint', 'app.' || $1, $1, 'https://app.' || $1 || '/api/v1/item/' || g, 'GET'
FROM generate_series(1, 10000) AS g`, suffix); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
INSERT INTO assets(type, domain, root_domain, url, service_type, port)
SELECT 'service', 'svc' || g || '.' || $1, $1, 'https://svc' || g || '.' || $1, 'http', 443
FROM generate_series(1, 100) AS g`, suffix); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
INSERT INTO assets(type, domain, root_domain)
SELECT 'subdomain', 'sub' || g || '.' || $1, $1
FROM generate_series(1, 100) AS g`, suffix); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE root_domain=$1`, suffix) })

	// Populate 5,000 covered claims across child + sources, 500 partial, 300 blocked, and 300 active reservations.
	childFact, _ := d.Exploration(child.ExplorationID).AddNode(KindFact, map[string]any{"summary": "bench fact", "evidence": "200 OK", "confidence": "observed"}, 5, "confirmed", "worker", nil)
	if _, err := d.Exec(`
INSERT INTO coverage_claims(task_id, asset_id, domain, status, outcome, evidence_node_id, method, source, attempt_count)
SELECT $1, a.id, 'authentication', 'covered', 'no_issue', $2, 'auth probe', 'worker', 1
FROM (SELECT id FROM assets WHERE root_domain=$3 AND type='endpoint' ORDER BY id LIMIT 2500) a`, child.ID, childFact, suffix); err != nil {
		t.Fatal(err)
	}
	srcFact, _ := d.Exploration(d.GetTaskOrZero(sourceIDs[0])).AddNode(KindFact, map[string]any{"summary": "src fact", "evidence": "200 OK", "confidence": "observed"}, 5, "confirmed", "worker", nil)
	if _, err := d.Exec(`
INSERT INTO coverage_claims(task_id, asset_id, domain, status, outcome, evidence_node_id, method, source, attempt_count)
SELECT $1, a.id, 'xss', 'covered', 'no_issue', $2, 'xss probe', 'worker', 1
FROM (SELECT id FROM assets WHERE root_domain=$3 AND type='endpoint' ORDER BY id LIMIT 2500) a`, sourceIDs[0], srcFact, suffix); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
INSERT INTO coverage_claims(task_id, asset_id, domain, status, reason, source, attempt_count)
SELECT $1, a.id, 'injection', 'partial', 'first pass done', 'worker', 1
FROM (SELECT id FROM assets WHERE root_domain=$2 AND type='endpoint' ORDER BY id LIMIT 500) a`, child.ID, suffix); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`
INSERT INTO coverage_claims(task_id, asset_id, domain, status, reason, blocked_until, source, attempt_count)
SELECT $1, a.id, 'ssrf', 'blocked', 'waf', now() + interval '1 hour', 'worker', 1
FROM (SELECT id FROM assets WHERE root_domain=$2 AND type='endpoint' ORDER BY id LIMIT 300) a`, child.ID, suffix); err != nil {
		t.Fatal(err)
	}
	// 300 active reservations on open intents.
	if _, err := d.Exec(`
WITH ins_intents AS (
  INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
  SELECT $1, 'intent', jsonb_build_object('summary', 'bench intent ' || g), 5, 'open', 'planner'
  FROM generate_series(1, 300) AS g
  RETURNING id
), numbered_intents AS (
  SELECT id, row_number() OVER (ORDER BY id) AS rn FROM ins_intents
), numbered_assets AS (
  SELECT id, row_number() OVER (ORDER BY id) AS rn
  FROM (SELECT id FROM assets WHERE root_domain=$2 AND type='endpoint' ORDER BY id LIMIT 300) sub
)
INSERT INTO coverage_reservations(task_id, asset_id, domain, intent_id, expires_at)
SELECT $3, na.id, 'access_control', ni.id, now() + interval '2 hours'
FROM numbered_intents ni JOIN numbered_assets na ON na.rn = ni.rn`, child.ExplorationID, suffix, child.ID); err != nil {
		t.Fatal(err)
	}

	_, _ = d.Exec(`ANALYZE assets, task_scope, coverage_claims, coverage_reservations, exploration_nodes`)

	measure := func(name string, runs int, fn func() error) (time.Duration, time.Duration) {
		times := make([]time.Duration, 0, runs)
		for i := 0; i < runs; i++ {
			t0 := time.Now()
			if err := fn(); err != nil {
				t.Fatalf("%s run %d failed: %v", name, i, err)
			}
			times = append(times, time.Since(t0))
		}
		sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
		p50 := times[len(times)/2]
		p95 := times[(len(times)*95)/100]
		t.Logf("BENCH %-30s runs=%d p50=%v p95=%v max=%v", name, runs, p50, p95, times[len(times)-1])
		return p50, p95
	}

	var sum *DomainCoverageSummary
	aggP50, aggP95 := measure("TaskDomainCoverage (81.1k)", 15, func() error {
		var err error
		sum, err = as.TaskDomainCoverage(child.ID)
		return err
	})
	if sum.Applicable != 81100 {
		t.Fatalf("expected 81100 applicable pairs, got %d", sum.Applicable)
	}

	_, topNP95 := measure("ListPlannerCoverageGaps top-10", 15, func() error {
		p, err := as.ListPlannerCoverageGaps(child.ID, CoverageGapFilter{Limit: 10})
		if err != nil {
			return err
		}
		if len(p.Gaps) != 10 {
			return fmt.Errorf("got %d gaps, want 10", len(p.Gaps))
		}
		return nil
	})
	_, uiPageP95 := measure("ListCoverageGapsUI page1 (20)", 15, func() error {
		p, err := as.ListCoverageGapsUI(child.ID, CoverageGapFilter{Page: 1, PageSize: 20, Status: CoverageStatusUntested})
		if err != nil {
			return err
		}
		if len(p.Gaps) != 20 {
			return fmt.Errorf("got %d ui gaps, want 20", len(p.Gaps))
		}
		return nil
	})
	_, uiClaimsP95 := measure("ListCoverageClaims page1 (20)", 15, func() error {
		p, err := as.ListCoverageClaims(child.ID, CoverageClaimFilter{Page: 1, PageSize: 20})
		if err != nil {
			return err
		}
		if len(p.Claims) != 20 {
			return fmt.Errorf("got %d claims, want 20", len(p.Claims))
		}
		return nil
	})
	_, graphP95 := measure("BuildCoverageGraph (10.2k)", 5, func() error {
		g, err := as.BuildCoverageGraph(child.ID, child.ExplorationID)
		if err != nil {
			return err
		}
		if len(g.Nodes) < 10000 {
			return fmt.Errorf("unexpected graph node count %d", len(g.Nodes))
		}
		return nil
	})

	// Log EXPLAIN (ANALYZE, BUFFERS) for the tier-1 planner top-N query and bucket aggregate query.
	mask, _ := as.loadScopeBranchMask(child.ID)
	tierSQL := buildTierAssetsCTE(mask, coveragePriorityTiers[0])
	explainTopN := `EXPLAIN (ANALYZE, BUFFERS) WITH ` + domainCoverageScopeCTE + `,
tier_ids AS (` + tierSQL + `),
ordered_assets AS MATERIALIZED (
  SELECT a.id, a.type, COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label,
         a.service_type, a.service_name, a.url, a.method, a.port, a.category,
         a.technologies, a.auth, a.params, a.extra
  FROM tier_ids tid JOIN assets a ON a.id = tid.id ORDER BY a.id ASC LIMIT 64
)
SELECT a.id, a.type, a.label, dom.key
FROM ordered_assets a
CROSS JOIN LATERAL unnest(coverage_applicable_domains(
  a.type, a.service_type, a.service_name, a.url, a.method,
  a.port, a.category, a.technologies, a.auth, a.params, a.extra
)) AS dom(key)
LEFT JOIN coverage_claims lc ON lc.task_id=$1 AND lc.asset_id=a.id AND lc.domain=dom.key
LEFT JOIN LATERAL (
  SELECT r.intent_id FROM coverage_reservations r
  JOIN exploration_nodes n ON n.id=r.intent_id AND n.kind='intent' AND n.state IN ('open','running','paused')
  WHERE r.task_id=$1 AND r.asset_id=a.id AND r.domain=dom.key AND r.expires_at > now() LIMIT 1
) res ON true
WHERE ($3 = 0 OR a.id > $3 OR (a.id = $3 AND dom.key > $4))
  AND NOT EXISTS (SELECT 1 FROM coverage_claims cc JOIN context_tasks ctx ON ctx.task_id=cc.task_id WHERE cc.asset_id=a.id AND cc.domain=dom.key AND cc.status='covered')
  AND (lc.status IS NULL OR lc.status = 'partial' OR (lc.status = 'not_applicable' AND (lc.approved_by IS NULL OR lc.approved_at IS NULL)))
  AND res.intent_id IS NULL
ORDER BY a.id ASC, dom.key ASC LIMIT $5`
	rows, err := d.Query(explainTopN, child.ID, int64(0), int64(0), "", 11)
	if err != nil {
		t.Fatal(err)
	}
	var planLines []string
	for rows.Next() {
		var line string
		_ = rows.Scan(&line)
		planLines = append(planLines, line)
	}
	rows.Close()
	t.Logf("EXPLAIN planner top-N:\n%s", strings.Join(planLines, "\n"))

	t.Logf("SUMMARY: agg_p50=%v agg_p95=%v topN_p95=%v ui_page_p95=%v ui_claims_p95=%v legacy_graph_p95=%v",
		aggP50, aggP95, topNP95, uiPageP95, uiClaimsP95, graphP95)

	if topNP95 > 200*time.Millisecond {
		t.Fatalf("planner top-N p95=%v exceeds 200ms budget", topNP95)
	}
	if uiPageP95 > 500*time.Millisecond {
		t.Fatalf("UI page p95=%v exceeds 500ms budget", uiPageP95)
	}
}

func (d *DB) GetTaskOrZero(id int64) int64 {
	tk, err := d.GetTask(id)
	if err != nil || tk == nil {
		return 0
	}
	return tk.ExplorationID
}
