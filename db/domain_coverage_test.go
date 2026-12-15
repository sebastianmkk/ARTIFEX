package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func boolPtr(v bool) *bool { return &v }
func intPtr(v int) *int    { return &v }

func openDomainCovTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		d.Close()
		t.Fatal(err)
	}
	if err := d.EnsureLLMRecordsTable(); err != nil {
		d.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func mustCreateDomainCovTask(t *testing.T, d *DB, name string, covOn, domOn bool, sources ...int64) *Task {
	t.Helper()
	tk, err := d.CreateTaskWithOptions(name, "goal "+name, TaskCreateOptions{
		Name:                  name,
		CoverageEnabled:       boolPtr(covOn),
		DomainCoverageEnabled: boolPtr(domOn),
		SourceTaskIDs:         sources,
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions(%s): %v", name, err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	return tk
}

func mustInsertTestAsset(t *testing.T, d *DB, typ, domain, rootDomain, ip, rawURL, svcType, svcName, method string, port *int, extra map[string]any, auth []map[string]any, params []map[string]any, techs []string, category string) int64 {
	t.Helper()
	extraJSON, _ := json.Marshal(extra)
	if len(extraJSON) == 0 || string(extraJSON) == "null" {
		extraJSON = []byte("{}")
	}
	var authArr []string
	for _, a := range auth {
		b, _ := json.Marshal(a)
		authArr = append(authArr, string(b))
	}
	var paramArr []string
	for _, p := range params {
		b, _ := json.Marshal(p)
		paramArr = append(paramArr, string(b))
	}
	var id int64
	err := d.QueryRow(`
INSERT INTO assets(type, domain, root_domain, ip, url, service_type, service_name, method, port, category, technologies, auth, params, extra)
VALUES ($1, NULLIF($2,''), NULLIF($3,''), NULLIF($4,''), NULLIF($5,''), NULLIF($6,''), NULLIF($7,''), NULLIF($8,''), $9, NULLIF($10,''), COALESCE($11::text[],'{}'), COALESCE($12::jsonb[],'{}'), COALESCE($13::jsonb[],'{}'), $14::jsonb)
RETURNING id`,
		typ, domain, rootDomain, ip, rawURL, svcType, svcName, method, port, category, techs, authArr, paramArr, string(extraJSON),
	).Scan(&id)
	if err != nil {
		t.Fatalf("insert test asset (%s): %v", typ, err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, id) })
	return id
}

func TestDomainCoverageCapabilityMatrixParity(t *testing.T) {
	d := openDomainCovTestDB(t)
	cases := []struct {
		name       string
		asset      Asset
		wantBucket string
		wantCount  int
	}{
		{"endpoint", Asset{Type: "endpoint", URL: "https://ex.test/login", Method: "POST"}, "endpoint8", 8},
		{"http_service", Asset{Type: "service", ServiceType: "http", URL: "https://ex.test"}, "all9", 9},
		{"non_http_plain", Asset{Type: "service", ServiceType: "other", ServiceName: "ntp", Port: intPtr(123)}, "base2", 2},
		{"non_http_ssh_name", Asset{Type: "service", ServiceType: "other", ServiceName: "ssh", Port: intPtr(2222)}, "auth4", 4},
		{"non_http_port_5432", Asset{Type: "service", ServiceType: "other", ServiceName: "custom", Port: intPtr(5432)}, "auth4", 4},
		{"non_http_auth_meta", Asset{Type: "service", ServiceType: "other", ServiceName: "custom", Port: intPtr(9999), Auth: []map[string]any{{"type": "basic"}}}, "auth4", 4},
		{"non_http_tech", Asset{Type: "service", ServiceType: "other", ServiceName: "custom", Port: intPtr(9998), Technologies: []string{"OpenSSH 9.0"}}, "auth4", 4},
		{"app_plain_mobile", Asset{Type: "app", AppName: "DemoApp", Category: "mobile"}, "base2", 2},
		{"app_auth_only", Asset{Type: "app", AppName: "AuthApp", Auth: []map[string]any{{"type": "oauth"}}}, "auth4", 4},
		{"app_web_url", Asset{Type: "app", AppName: "WebApp", URL: "https://app.ex.test"}, "all9", 9},
		{"app_web_category", Asset{Type: "app", AppName: "SPA", Category: "webapp"}, "all9", 9},
		{"root_domain", Asset{Type: "root_domain", Domain: "ex.test"}, "base2", 2},
		{"subdomain", Asset{Type: "subdomain", Domain: "api.ex.test", RootDomain: "ex.test"}, "base2", 2},
		{"ip", Asset{Type: "ip", IP: "198.51.100.10"}, "base2", 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			goBucket := AssetCoverageBucket(&tc.asset)
			goDomains := ApplicableDomainsForAsset(&tc.asset)
			if goBucket != tc.wantBucket || len(goDomains) != tc.wantCount {
				t.Fatalf("Go matrix mismatch: bucket=%s (want %s), len=%d (want %d)", goBucket, tc.wantBucket, len(goDomains), tc.wantCount)
			}

			extraJSON, _ := json.Marshal(tc.asset.Extra)
			if len(extraJSON) == 0 || string(extraJSON) == "null" {
				extraJSON = []byte("{}")
			}
			var authArr, paramArr []string
			for _, a := range tc.asset.Auth {
				b, _ := json.Marshal(a)
				authArr = append(authArr, string(b))
			}
			for _, p := range tc.asset.Params {
				b, _ := json.Marshal(p)
				paramArr = append(paramArr, string(b))
			}
			var sqlBucket string
			var sqlDomainsJSON string
			err := d.QueryRow(`
SELECT coverage_asset_bucket($1,$2,$3,$4,$5,$6,$7,$8::text[],$9::jsonb[],$10::jsonb[],$11::jsonb),
       array_to_json(coverage_applicable_domains($1,$2,$3,$4,$5,$6,$7,$8::text[],$9::jsonb[],$10::jsonb[],$11::jsonb))::text`,
				tc.asset.Type, tc.asset.ServiceType, tc.asset.ServiceName, tc.asset.URL, tc.asset.Method,
				tc.asset.Port, tc.asset.Category, tc.asset.Technologies, authArr, paramArr, string(extraJSON),
			).Scan(&sqlBucket, &sqlDomainsJSON)
			if err != nil {
				t.Fatalf("SQL matrix query: %v", err)
			}
			var sqlDomains []string
			_ = json.Unmarshal([]byte(sqlDomainsJSON), &sqlDomains)
			sort.Strings(goDomains)
			sort.Strings(sqlDomains)
			if sqlBucket != goBucket || !reflect.DeepEqual(sqlDomains, goDomains) {
				t.Fatalf("SQL/Go parity mismatch: sql=(%s,%v) go=(%s,%v)", sqlBucket, sqlDomains, goBucket, goDomains)
			}
		})
	}
}

func TestDomainCoveragePairFoldingPropertyAndInheritance(t *testing.T) {
	d := openDomainCovTestDB(t)
	as := d.Assets()
	suffix := fmt.Sprintf("fold-%d.test", time.Now().UnixNano())

	grandparent := mustCreateDomainCovTask(t, d, "grandparent", true, true)
	sourceA := mustCreateDomainCovTask(t, d, "sourceA", true, true, grandparent.ID)
	sourceB := mustCreateDomainCovTask(t, d, "sourceB", true, true)
	child := mustCreateDomainCovTask(t, d, "child", true, true, sourceA.ID, sourceB.ID)

	epID := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/api", "", "", "POST", nil, nil, nil, nil, nil, "")
	if _, err := as.AddAgentScope(sourceA.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(sourceB.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(grandparent.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}

	// Grandparent covers injection — must NOT be inherited by child (non-recursive).
	gpFact, err := d.Exploration(grandparent.ExplorationID).AddNode(KindFact, map[string]any{"summary": "gp", "evidence": "curl ok", "confidence": "observed"}, 5, "confirmed", "worker", []int64{epID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: grandparent.ID, AssetID: epID, Domain: "injection", Status: CoverageStatusCovered,
		Outcome: CoverageOutcomeNoIssue, EvidenceNodeID: &gpFact, Method: "SQLi probe on POST /api",
		Source: CoverageSourceWorker, EvidenceText: "curl ok", Confidence: "observed",
	}); err != nil {
		t.Fatal(err)
	}

	// SourceA covers authentication, blocks xss, marks ssrf partial, approves N/A on business_logic, and reserves exposure.
	srcAFact, _ := d.Exploration(sourceA.ExplorationID).AddNode(KindFact, map[string]any{"summary": "sa", "evidence": "curl auth", "confidence": "observed"}, 5, "confirmed", "worker", []int64{epID})
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: sourceA.ID, AssetID: epID, Domain: "authentication", Status: CoverageStatusCovered,
		Outcome: CoverageOutcomeNoIssue, EvidenceNodeID: &srcAFact, Method: "POST /api invalid creds",
		Source: CoverageSourceWorker, EvidenceText: "curl auth", Confidence: "observed",
	}); err != nil {
		t.Fatal(err)
	}
	future := time.Now().UTC().Add(1 * time.Hour)
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: sourceA.ID, AssetID: epID, Domain: "xss", Status: CoverageStatusBlocked,
		Reason: "source WAF block", BlockedUntil: &future, Source: CoverageSourceWorker,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: sourceA.ID, AssetID: epID, Domain: "ssrf", Status: CoverageStatusPartial,
		Reason: "source partial probe", Source: CoverageSourceWorker,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: sourceA.ID, AssetID: epID, Domain: "business_logic", Status: CoverageStatusNotApplicable,
		EvidenceNodeID: &srcAFact, Reason: "stateless endpoint", EvidenceText: "curl auth",
		Source: CoverageSourcePlanner, ApprovedBy: "planner",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(sourceA.ExplorationID).CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: sourceA.ID, ExplorationID: sourceA.ExplorationID, Summary: "source active reservation",
		CoverageTargets: []CoverageTarget{{AssetID: epID, Domain: "exposure"}},
	}); err != nil {
		t.Fatal(err)
	}

	// SourceB ALSO covers authentication (same pair as SourceA — must fold, never double-count!).
	srcBFact, _ := d.Exploration(sourceB.ExplorationID).AddNode(KindFact, map[string]any{"summary": "sb", "evidence": "curl auth b", "confidence": "observed"}, 5, "confirmed", "worker", []int64{epID})
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: sourceB.ID, AssetID: epID, Domain: "authentication", Status: CoverageStatusCovered,
		Outcome: CoverageOutcomeFinding, EvidenceNodeID: &srcBFact, Method: "auth bypass replay",
		Source: CoverageSourceWorker, EvidenceText: "curl auth b", Confidence: "observed",
	}); err != nil {
		t.Fatal(err)
	}

	// Child writes local blocked on authentication (source covered must win!), partial on access_control,
	// pending N/A on file_deserialization, approved N/A on exposure, and local blocked on xss.
	childFact, _ := d.Exploration(child.ExplorationID).AddNode(KindFact, map[string]any{"summary": "child", "evidence": "observed headers", "confidence": "observed"}, 5, "confirmed", "worker", []int64{epID})
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: child.ID, AssetID: epID, Domain: "authentication", Status: CoverageStatusBlocked,
		Reason: "child rate limited", BlockedUntil: &future, Source: CoverageSourceWorker,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: child.ID, AssetID: epID, Domain: "access_control", Status: CoverageStatusPartial,
		Reason: "checked user role only", Source: CoverageSourceWorker,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: child.ID, AssetID: epID, Domain: "file_deserialization", Status: CoverageStatusNotApplicable,
		EvidenceNodeID: &childFact, Reason: "worker proposal only", EvidenceText: "observed headers",
		Source: CoverageSourceWorker,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: child.ID, AssetID: epID, Domain: "exposure", Status: CoverageStatusNotApplicable,
		EvidenceNodeID: &childFact, Reason: "approved N/A", EvidenceText: "observed headers",
		Source: CoverageSourcePlanner, ApprovedBy: "planner",
	}); err != nil {
		t.Fatal(err)
	}
	past := time.Now().UTC().Add(-10 * time.Minute)
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: child.ID, AssetID: epID, Domain: "xss", Status: CoverageStatusBlocked,
		Reason: "transient 429", BlockedUntil: &past, Source: CoverageSourceWorker,
	}); err != nil {
		t.Fatal(err)
	}

	sum, err := as.TaskDomainCoverage(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Endpoint has 8 domains:
	// authentication -> covered (inherited from sourceA/sourceB wins over child blocked; NOT double counted!)
	// access_control -> partial (child)
	// exposure -> not_applicable (child approved; sourceA reservation does NOT suppress child!)
	// xss -> blocked (child, retryable)
	// injection -> untested (grandparent NOT inherited)
	// ssrf -> untested (sourceA partial NOT inherited)
	// business_logic -> untested (sourceA N/A NOT inherited)
	// file_deserialization -> untested (child worker N/A is pending approval -> does NOT reduce denominator!)
	if sum.Applicable != 8 || sum.Covered != 1 || sum.Partial != 1 || sum.Blocked != 1 || sum.NotApplicable != 1 || sum.Untested != 4 || sum.PendingNotApplicable != 1 || sum.RetryBlocked != 1 || sum.InFlight != 0 {
		t.Fatalf("unexpected folded summary: %+v", sum)
	}
	if sum.Covered+sum.Partial+sum.Blocked+sum.NotApplicable+sum.Untested != sum.Applicable {
		t.Fatalf("invariant violated: %+v", sum)
	}
	wantPct := 1.0 / 7.0
	if sum.Pct == nil || *sum.Pct < wantPct-1e-6 || *sum.Pct > wantPct+1e-6 {
		t.Fatalf("pct=%v, want %f", sum.Pct, wantPct)
	}

	// Child claims did not mutate sourceA; sourceA still has its own counts.
	srcASum, err := as.TaskDomainCoverage(sourceA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if srcASum.Covered != 2 { // sourceA covered authentication + inherited grandparent injection
		t.Fatalf("sourceA covered=%d, want 2 (auth + grandparent injection)", srcASum.Covered)
	}

	// Child planner gaps include untested + partial, exclude covered/approved N/A/blocked, and expose retry_blocked_gaps.
	gaps, err := as.ListPlannerCoverageGaps(child.ID, CoverageGapFilter{Limit: 20, IncludeRetryBlocked: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(gaps.Gaps) != 5 { // 4 untested + 1 partial (access_control)
		t.Fatalf("child planner gaps=%d, want 5: %+v", len(gaps.Gaps), gaps.Gaps)
	}
	if len(gaps.RetryBlockedGaps) != 1 || gaps.RetryBlockedGaps[0].Domain != "xss" {
		t.Fatalf("retry blocked gaps=%+v, want [xss]", gaps.RetryBlockedGaps)
	}
}

func TestDomainCoverageCanonicalTargetAndInterceptionParity(t *testing.T) {
	d := openDomainCovTestDB(t)
	as := d.Assets()
	task := mustCreateDomainCovTask(t, d, "scope-parity", true, true)

	// IP/CIDR scope must match IP-literal hostname stored in assets.domain as well as assets.ip.
	if _, err := as.AddAgentScope(task.ID, "cidr", "203.0.113.240/28", "net scope", "manual"); err != nil {
		t.Fatal(err)
	}
	ipLiteralEp := mustInsertTestAsset(t, d, "endpoint", "203.0.113.242", "", "", "http://203.0.113.242/admin", "", "", "GET", nil, nil, nil, nil, nil, "")
	outOfScopeEp := mustInsertTestAsset(t, d, "endpoint", "outside.example.test", "example.test", "", "https://outside.example.test/x", "", "", "GET", nil, nil, nil, nil, nil, "")
	// Anchor outOfScopeEp to a fact node — it enters contextCoverageCTE (asset coverage) but MUST NOT enter domainCoverageTargetCTE!
	anchorFact, err := d.Exploration(task.ExplorationID).AddNode(KindFact, map[string]any{"summary": "anchored out of scope", "evidence": "seen", "confidence": "observed"}, 5, "confirmed", "worker", []int64{outOfScopeEp})
	if err != nil {
		t.Fatal(err)
	}

	sum, err := as.TaskDomainCoverage(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Applicable != 8 { // ONLY ipLiteralEp (8 domains); anchor-only outOfScopeEp excluded!
		t.Fatalf("applicable=%d, want 8 (anchor-only asset must not enter domain targets)", sum.Applicable)
	}

	// Claim on anchor-only out-of-scope asset must fail with ErrCoverageScopeDenied.
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: task.ID, AssetID: outOfScopeEp, Domain: "xss", Status: CoverageStatusCovered,
		Outcome: CoverageOutcomeNoIssue, EvidenceNodeID: &anchorFact, Method: "GET /x reflected check",
		Source: CoverageSourceWorker, EvidenceText: "seen", Confidence: "observed",
	}); !errors.Is(err, ErrCoverageScopeDenied) {
		t.Fatalf("expected ErrCoverageScopeDenied for anchor-only out-of-scope asset, got %v", err)
	}

	// Add task block interception rule blocking 203.0.113.242 -> blocks both claims and coverage intents!
	if _, err := d.Exec(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1, true, 'block', 'exact_domain', '203.0.113.242', 'deny test')`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(task.ExplorationID).CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "blocked by intercept",
		CoverageTargets: []CoverageTarget{{AssetID: ipLiteralEp, Domain: "xss"}},
	}); !errors.Is(err, ErrCoverageScopeDenied) {
		t.Fatalf("expected ErrCoverageScopeDenied on intercepted coverage target, got %v", err)
	}
}

func TestDomainCoverageLifecycleTransitionsAndAdversarialWorkerClaims(t *testing.T) {
	d := openDomainCovTestDB(t)
	as := d.Assets()
	suffix := fmt.Sprintf("life-%d.test", time.Now().UnixNano())
	task := mustCreateDomainCovTask(t, d, "lifecycle", true, true)
	ep := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/pay", "", "", "POST", nil, nil, nil, nil, nil, "")
	epOther := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/other", "", "", "GET", nil, nil, nil, nil, nil, "")
	if _, err := as.AddAgentScope(task.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}

	es := d.Exploration(task.ExplorationID)
	intentA, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "Test auth and logic",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "authentication"}, {AssetID: ep, Domain: "business_logic"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	intentB, err := es.AddIntent(map[string]any{"summary": "untagged intent", "asset_ids": []int64{ep}}, 5, []int64{ep}, "planner")
	if err != nil {
		t.Fatal(err)
	}

	// Adversarial cases: every single one must fail AND persist zero facts/claims.
	adversarial := []struct {
		name string
		in   RecordFactWithCoverageInput
	}{
		{"wrong_owner_intent", RecordFactWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentB, OwnerNodeID: intentA, Role: CoverageSourceWorker, Worker: "w1",
			Summary: "spoofed intent", Evidence: "curl /pay -> 200", Confidence: "observed", AssetIDs: []int64{ep},
			Claims: []FactCoverageClaimInput{{AssetID: ep, Domain: "authentication", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "POST /pay auth check"}},
		}},
		{"pair_outside_coverage_targets", RecordFactWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentA, OwnerNodeID: intentA, Role: CoverageSourceWorker, Worker: "w1",
			Summary: "unrelated domain", Evidence: "curl /pay -> 200", Confidence: "observed", AssetIDs: []int64{ep},
			Claims: []FactCoverageClaimInput{{AssetID: ep, Domain: "xss", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "POST /pay xss check"}},
		}},
		{"generic_fact_9_claims_on_untagged_intent", RecordFactWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentB, OwnerNodeID: intentB, Role: CoverageSourceWorker, Worker: "w1",
			Summary: "nginx 1.24", Evidence: "Server: nginx", Confidence: "observed", AssetIDs: []int64{ep},
			Claims: []FactCoverageClaimInput{
				{AssetID: ep, Domain: "authentication", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "banner read"},
				{AssetID: ep, Domain: "access_control", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "banner read"},
				{AssetID: ep, Domain: "injection", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "banner read"},
				{AssetID: ep, Domain: "xss", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "banner read"},
			},
		}},
		{"empty_evidence", RecordFactWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentA, OwnerNodeID: intentA, Role: CoverageSourceWorker, Worker: "w1",
			Summary: "no ev", Evidence: "  ", Confidence: "observed", AssetIDs: []int64{ep},
			Claims: []FactCoverageClaimInput{{AssetID: ep, Domain: "authentication", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "POST /pay auth check"}},
		}},
		{"weak_method", RecordFactWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentA, OwnerNodeID: intentA, Role: CoverageSourceWorker, Worker: "w1",
			Summary: "weak method", Evidence: "HTTP 401", Confidence: "observed", AssetIDs: []int64{ep},
			Claims: []FactCoverageClaimInput{{AssetID: ep, Domain: "authentication", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "tested"}},
		}},
		{"inferred_no_issue", RecordFactWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentA, OwnerNodeID: intentA, Role: CoverageSourceWorker, Worker: "w1",
			Summary: "inferred neg", Evidence: "HTTP 401", Confidence: "inferred", AssetIDs: []int64{ep},
			Claims: []FactCoverageClaimInput{{AssetID: ep, Domain: "authentication", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "POST /pay invalid token"}},
		}},
		{"asset_not_anchored_in_fact", RecordFactWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentA, OwnerNodeID: intentA, Role: CoverageSourceWorker, Worker: "w1",
			Summary: "wrong anchor", Evidence: "HTTP 401", Confidence: "observed", AssetIDs: []int64{epOther},
			Claims: []FactCoverageClaimInput{{AssetID: ep, Domain: "authentication", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "POST /pay invalid token"}},
		}},
		{"inapplicable_service_surface_on_endpoint", RecordFactWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentB, OwnerNodeID: intentB, Role: CoverageSourceWorker, Worker: "w1",
			Summary: "bad domain", Evidence: "nmap", Confidence: "observed", AssetIDs: []int64{ep},
			Claims: []FactCoverageClaimInput{{AssetID: ep, Domain: "service_surface", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "nmap -sV port scan"}},
		}},
	}

	var beforeFacts int
	_ = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact'`, task.ExplorationID).Scan(&beforeFacts)
	for _, tc := range adversarial {
		if _, err := es.RecordFactWithCoverage(tc.in); err == nil {
			t.Fatalf("adversarial case %s unexpectedly succeeded", tc.name)
		}
	}
	var afterFacts, claimCount int
	_ = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact'`, task.ExplorationID).Scan(&afterFacts)
	_ = d.QueryRow(`SELECT count(*) FROM coverage_claims WHERE task_id=$1`, task.ID).Scan(&claimCount)
	if afterFacts != beforeFacts || claimCount != 0 {
		t.Fatalf("failed adversarial writes leaked rows: facts %d->%d claims=%d", beforeFacts, afterFacts, claimCount)
	}

	// Fault injection at every tx stage must roll back atomically.
	for _, stage := range []string{"after_node", "after_anchor", "after_yields", "after_claim"} {
		testFactCoverageFaultHook = func(s string) error {
			if s == stage {
				return fmt.Errorf("injected fault at %s", s)
			}
			return nil
		}
		_, err := es.RecordFactWithCoverage(RecordFactWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentA, OwnerNodeID: intentA, Role: CoverageSourceWorker, Worker: "w1",
			Summary: "fault test", Evidence: "HTTP 401 on invalid token", Confidence: "observed", AssetIDs: []int64{ep},
			Claims: []FactCoverageClaimInput{{AssetID: ep, Domain: "authentication", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "POST /pay with forged bearer token"}},
		})
		testFactCoverageFaultHook = nil
		if err == nil {
			t.Fatalf("expected fault injection error at %s", stage)
		}
	}
	_ = d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact'`, task.ExplorationID).Scan(&afterFacts)
	_ = d.QueryRow(`SELECT count(*) FROM coverage_claims WHERE task_id=$1`, task.ID).Scan(&claimCount)
	if afterFacts != beforeFacts || claimCount != 0 {
		t.Fatalf("fault injection leaked rows: facts %d->%d claims=%d", beforeFacts, afterFacts, claimCount)
	}

	// Valid covered/no_issue write -> then reject downgrade to blocked/partial/N/A -> then allow upgrade to covered/finding with newer evidence!
	f1, err := es.RecordFactWithCoverage(RecordFactWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentA, OwnerNodeID: intentA, Role: CoverageSourceWorker, Worker: "w1",
		Summary: "auth tested negative", Evidence: "POST /pay without token -> 401", Confidence: "observed", AssetIDs: []int64{ep},
		Claims: []FactCoverageClaimInput{{AssetID: ep, Domain: "authentication", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue, Method: "POST /pay with missing and expired JWT"}},
	})
	if err != nil {
		t.Fatalf("valid covered/no_issue failed: %v", err)
	}
	// Idempotent retry with same evidence succeeds without bumping attempt_count.
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: task.ID, AssetID: ep, Domain: "authentication", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue,
		EvidenceNodeID: &f1, IntentID: &intentA, Method: "POST /pay with missing and expired JWT",
		Source: CoverageSourceWorker, EvidenceText: "POST /pay without token -> 401", Confidence: "observed",
	}); err != nil {
		t.Fatalf("idempotent retry failed: %v", err)
	}
	var attempts int
	_ = d.QueryRow(`SELECT attempt_count FROM coverage_claims WHERE task_id=$1 AND asset_id=$2 AND domain='authentication'`, task.ID, ep).Scan(&attempts)
	if attempts != 1 {
		t.Fatalf("idempotent retry bumped attempt_count to %d", attempts)
	}

	// Downgrade to blocked, partial, or not_applicable must fail with ErrCoverageClaimDowngrade.
	future := time.Now().UTC().Add(time.Hour)
	for _, badStatus := range []CoverageClaimInput{
		{TaskID: task.ID, AssetID: ep, Domain: "authentication", Status: CoverageStatusBlocked, Reason: "waf", BlockedUntil: &future, Source: CoverageSourceWorker},
		{TaskID: task.ID, AssetID: ep, Domain: "authentication", Status: CoverageStatusPartial, Reason: "partial", Source: CoverageSourceWorker},
		{TaskID: task.ID, AssetID: ep, Domain: "authentication", Status: CoverageStatusNotApplicable, EvidenceNodeID: &f1, EvidenceText: "ev", Reason: "na", Source: CoverageSourcePlanner, ApprovedBy: "planner"},
	} {
		if _, err := as.UpsertCoverageClaim(badStatus); !errors.Is(err, ErrCoverageClaimDowngrade) {
			t.Fatalf("expected ErrCoverageClaimDowngrade for %s, got %v", badStatus.Status, err)
		}
	}

	// Upgrade covered/no_issue -> covered/finding with newer fact preserves history!
	f2, err := es.RecordFactWithCoverage(RecordFactWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentA, OwnerNodeID: intentA, Role: CoverageSourceWorker, Worker: "w1",
		Summary: "auth bypass found", Evidence: "alg=none accepted with 200", Confidence: "observed", AssetIDs: []int64{ep},
		Claims: []FactCoverageClaimInput{{AssetID: ep, Domain: "authentication", Status: CoverageStatusCovered, Outcome: CoverageOutcomeFinding, Method: "JWT alg=none replay on POST /pay"}},
	})
	if err != nil || f2 <= f1 {
		t.Fatalf("upgrade to covered/finding failed: f2=%d err=%v", f2, err)
	}
	// Downgrading covered/finding back to covered/no_issue must fail.
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: task.ID, AssetID: ep, Domain: "authentication", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue,
		EvidenceNodeID: &f1, Method: "older negative test", Source: CoverageSourceWorker, EvidenceText: "401", Confidence: "observed",
	}); !errors.Is(err, ErrCoverageClaimDowngrade) {
		t.Fatalf("expected ErrCoverageClaimDowngrade for finding->no_issue, got %v", err)
	}
	claimsPage, err := as.ListCoverageClaims(task.ID, CoverageClaimFilter{Domain: "authentication"})
	if err != nil || len(claimsPage.Claims) != 1 || len(claimsPage.Claims[0].EvidenceHistory) != 1 || claimsPage.Claims[0].AttemptCount != 2 {
		t.Fatalf("expected preserved evidence history and attempt_count=2, got %+v err=%v", claimsPage, err)
	}

	// Worker N/A proposal -> ApproveCoverageClaim approves and reduces denominator.
	if _, err := es.RecordFactWithCoverage(RecordFactWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentA, OwnerNodeID: intentA, Role: CoverageSourceWorker, Worker: "w1",
		Summary: "no workflow state", Evidence: "GET only static json", Confidence: "observed", AssetIDs: []int64{ep},
		Claims: []FactCoverageClaimInput{{AssetID: ep, Domain: "business_logic", Status: CoverageStatusNotApplicable, Reason: "stateless read endpoint"}},
	}); err != nil {
		t.Fatalf("worker N/A proposal failed: %v", err)
	}
	var naClaimID int64
	_ = d.QueryRow(`SELECT id FROM coverage_claims WHERE task_id=$1 AND asset_id=$2 AND domain='business_logic'`, task.ID, ep).Scan(&naClaimID)
	sumBefore, _ := as.TaskDomainCoverage(task.ID)
	if sumBefore.NotApplicable != 0 || sumBefore.PendingNotApplicable != 1 {
		t.Fatalf("unapproved N/A should not reduce denominator: %+v", sumBefore)
	}
	if err := as.ApproveCoverageClaim(task.ID, naClaimID, "reviewer"); err != nil {
		t.Fatalf("ApproveCoverageClaim failed: %v", err)
	}
	sumAfter, _ := as.TaskDomainCoverage(task.ID)
	if sumAfter.NotApplicable != 1 || sumAfter.PendingNotApplicable != 0 {
		t.Fatalf("approved N/A should reduce denominator: %+v", sumAfter)
	}
}

func TestDomainCoverageFindingAutoMapDispositionAndFaultInjection(t *testing.T) {
	d := openDomainCovTestDB(t)
	as := d.Assets()
	suffix := fmt.Sprintf("find-%d.test", time.Now().UnixNano())
	task := mustCreateDomainCovTask(t, d, "findings-cov", true, true)
	ep1 := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/q", "", "", "GET", nil, nil, nil, nil, nil, "")
	ep2 := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/r", "", "", "GET", nil, nil, nil, nil, nil, "")
	ipAsset := mustInsertTestAsset(t, d, "ip", "", "", "198.51.100.77", "", "", "", "", nil, nil, nil, nil, nil, "")
	if _, err := as.AddAgentScope(task.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(task.ID, "ip", "198.51.100.77", "test", "manual"); err != nil {
		t.Fatal(err)
	}

	es := d.Exploration(task.ExplorationID)
	ctx := context.Background()

	// 1. Pending finding does NOT auto-map.
	fPending, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "SQLi", Name: "SQLi pending", Severity: "high",
		Summary: "possible sqli", Evidence: "sleep(5) delayed 5.1s", Worker: "w1", AssetIDs: []int64{ep1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fPending.CoverageStatus != "skipped_unconfirmed" {
		t.Fatalf("pending finding coverage_status=%q, want skipped_unconfirmed", fPending.CoverageStatus)
	}
	var cnt int
	_ = d.QueryRow(`SELECT count(*) FROM coverage_claims WHERE task_id=$1`, task.ID).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("pending finding created %d claims, want 0", cnt)
	}

	// 2. Confirming the finding via SetFindingStatusWithNotify auto-maps covered/finding!
	if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fPending.FindingID, FindingConfirmed); err != nil || !found {
		t.Fatalf("confirm finding failed: found=%v err=%v", found, err)
	}
	_ = d.QueryRow(`SELECT count(*) FROM coverage_claims WHERE task_id=$1 AND asset_id=$2 AND domain='injection' AND status='covered' AND outcome='finding' AND source='automatic'`, task.ID, ep1).Scan(&cnt)
	if cnt != 1 {
		t.Fatalf("confirmed finding should auto-map 1 injection claim, got %d", cnt)
	}

	// 3. Marking false_positive / ignored / duplicate revokes the automatic claim!
	if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fPending.FindingID, FindingFalsePositive); err != nil || !found {
		t.Fatalf("mark false_positive failed: %v", err)
	}
	_ = d.QueryRow(`SELECT count(*) FROM coverage_claims WHERE task_id=$1 AND asset_id=$2 AND domain='injection'`, task.ID, ep1).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("false_positive should revoke automatic claim, still have %d", cnt)
	}

	// 4. Multi-asset confirmed finding must NOT fan out to every supplied asset!
	fMulti, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "XSS", Name: "multi", Severity: "medium", Status: FindingConfirmed,
		Summary: "reflected xss", Evidence: "<script>alert(1)</script> echoed", Worker: "w1", AssetIDs: []int64{ep1, ep2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fMulti.CoverageStatus != "skipped_multi_asset" {
		t.Fatalf("multi-asset finding coverage_status=%q, want skipped_multi_asset", fMulti.CoverageStatus)
	}
	_ = d.QueryRow(`SELECT count(*) FROM coverage_claims WHERE task_id=$1 AND domain='xss'`, task.ID).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("multi-asset finding fanned out to %d claims, want 0", cnt)
	}

	// 5. Unknown vulnclass and inapplicable domain (XSS on IP) remain unclaimed.
	fUnknown, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "custom_weird_issue", Name: "unknown", Severity: "low", Status: FindingConfirmed,
		Summary: "weird", Evidence: "raw output", Worker: "w1", AssetIDs: []int64{ep1},
	})
	if err != nil || fUnknown.CoverageStatus != "skipped_unknown_vulnclass" {
		t.Fatalf("unknown vulnclass got status=%q err=%v", fUnknown.CoverageStatus, err)
	}
	fInapp, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "reflected-xss", Name: "xss on ip", Severity: "low", Status: FindingConfirmed,
		Summary: "bad mapping", Evidence: "raw output", Worker: "w1", AssetIDs: []int64{ipAsset},
	})
	if err != nil || fInapp.CoverageStatus != "skipped_inapplicable" {
		t.Fatalf("inapplicable domain got status=%q err=%v", fInapp.CoverageStatus, err)
	}

	// 6. Prior covered/no_issue claim upgraded by confirmed finding is restored when finding is dismissed!
	negFact, _ := es.AddNode(KindFact, map[string]any{"summary": "initial neg", "evidence": "no xss on param a", "confidence": "observed"}, 5, "confirmed", "worker", []int64{ep1})
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: task.ID, AssetID: ep1, Domain: "xss", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue,
		EvidenceNodeID: &negFact, Method: "tested param a with payloads", Source: CoverageSourceWorker,
		EvidenceText: "no xss on param a", Confidence: "observed",
	}); err != nil {
		t.Fatal(err)
	}
	fConf, err := es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "reflected_xss", Name: "real xss", Severity: "high", Status: FindingConfirmed,
		Summary: "param b reflected", Evidence: "GET /q?b=<img> -> reflected unescaped", Worker: "w1", AssetIDs: []int64{ep1},
	})
	if err != nil || fConf.CoverageStatus != "mapped" {
		t.Fatalf("confirmed xss should map, got status=%q err=%v", fConf.CoverageStatus, err)
	}
	if err := es.SetNodeState(fConf.NodeID, "dismissed"); err != nil {
		t.Fatal(err)
	}
	var outcome string
	var evID int64
	if err := d.QueryRow(`SELECT outcome, evidence_node_id FROM coverage_claims WHERE task_id=$1 AND asset_id=$2 AND domain='xss'`, task.ID, ep1).Scan(&outcome, &evID); err != nil {
		t.Fatal(err)
	}
	if outcome != CoverageOutcomeNoIssue || evID != negFact {
		t.Fatalf("dismissed finding should restore prior covered/no_issue claim, got outcome=%q evID=%d", outcome, evID)
	}

	// 7. Fault injection during finding coverage claim rolls back finding + notification + claim atomically.
	var beforeFindings, beforeEvents int
	_ = d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&beforeFindings)
	_ = d.QueryRow(`SELECT count(*) FROM notification_events`).Scan(&beforeEvents)
	testFindingCoverageFaultHook = func(stage string) error { return fmt.Errorf("injected %s", stage) }
	_, err = es.RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, VulnClass: "ssrf", Name: "ssrf", Severity: "high", Status: FindingConfirmed,
		Summary: "ssrf", Evidence: "metadata response", Worker: "w1", AssetIDs: []int64{ep1},
	})
	testFindingCoverageFaultHook = nil
	if err == nil {
		t.Fatal("expected fault injection error in RecordFinding")
	}
	var afterFindings, afterEvents int
	_ = d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&afterFindings)
	_ = d.QueryRow(`SELECT count(*) FROM notification_events`).Scan(&afterEvents)
	if afterFindings != beforeFindings || afterEvents != beforeEvents {
		t.Fatalf("finding fault injection leaked: findings %d->%d events %d->%d", beforeFindings, afterFindings, beforeEvents, afterEvents)
	}
}

func TestDomainCoverageReservationsConcurrencyAndTransitions(t *testing.T) {
	d := openDomainCovTestDB(t)
	as := d.Assets()
	suffix := fmt.Sprintf("res-%d.test", time.Now().UnixNano())
	task := mustCreateDomainCovTask(t, d, "reservations", true, true)
	ep := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/u", "", "", "POST", nil, nil, nil, nil, nil, "")
	if _, err := as.AddAgentScope(task.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)

	// Per-intent cap (>3 targets rejected) and duplicate within same intent rejected.
	if _, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "too many",
		CoverageTargets: []CoverageTarget{
			{AssetID: ep, Domain: "authentication"},
			{AssetID: ep, Domain: "access_control"},
			{AssetID: ep, Domain: "injection"},
			{AssetID: ep, Domain: "xss"},
		},
	}); !errors.Is(err, ErrCoverageClaimInvalid) {
		t.Fatalf("expected cap rejection, got %v", err)
	}
	if _, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "dup pair",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "xss"}, {AssetID: ep, Domain: "xss"}},
	}); !errors.Is(err, ErrCoverageClaimInvalid) {
		t.Fatalf("expected duplicate pair rejection, got %v", err)
	}

	// Concurrent race: 8 goroutines attempt to reserve the exact same (ep, xss) pair -> strictly 1 winner!
	const racers = 8
	var wg sync.WaitGroup
	var wins atomic.Int32
	var conflicts atomic.Int32
	var winnerIntent atomic.Int64
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			id, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
				TaskID: task.ID, ExplorationID: task.ExplorationID,
				Summary:         fmt.Sprintf("racer %d", idx),
				CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "xss"}},
			})
			if err == nil {
				wins.Add(1)
				winnerIntent.Store(id)
			} else if errors.Is(err, ErrCoverageReservationConflict) {
				conflicts.Add(1)
			} else {
				t.Errorf("unexpected racer error: %v", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != racers-1 {
		t.Fatalf("race result wins=%d conflicts=%d, want 1 and %d", wins.Load(), conflicts.Load(), racers-1)
	}

	// Verify asset_ids union & exploration_anchors created even though AssetIDs was omitted!
	winNode, err := es.GetNode(winnerIntent.Load())
	if err != nil || winNode == nil {
		t.Fatalf("winning intent missing: err=%v", err)
	}
	var anchorExists bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2)`, winnerIntent.Load(), ep).Scan(&anchorExists); err != nil || !anchorExists {
		t.Fatalf("coverage_targets asset should union into exploration_anchors: exists=%v err=%v", anchorExists, err)
	}

	// Verify open -> running -> paused keeps reservation; blocked releases it; reopen re-acquires it!
	for _, activeState := range []string{"running", "paused"} {
		if err := es.SetIntentState(winnerIntent.Load(), activeState); err != nil {
			t.Fatal(err)
		}
		var rcnt int
		_ = d.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, winnerIntent.Load()).Scan(&rcnt)
		if rcnt != 1 {
			t.Fatalf("state %s should keep reservation, got %d", activeState, rcnt)
		}
	}
	if err := es.SetIntentState(winnerIntent.Load(), "blocked"); err != nil {
		t.Fatal(err)
	}
	var rcnt int
	_ = d.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, winnerIntent.Load()).Scan(&rcnt)
	if rcnt != 0 {
		t.Fatalf("terminal state blocked should release reservation, got %d", rcnt)
	}

	// Reopen re-acquires reservation when free.
	reopened, err := es.ReopenIntent(winnerIntent.Load())
	if err != nil || !reopened {
		t.Fatalf("ReopenIntent failed: reopened=%v err=%v", reopened, err)
	}
	_ = d.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, winnerIntent.Load()).Scan(&rcnt)
	if rcnt != 1 {
		t.Fatalf("ReopenIntent should re-acquire reservation, got %d", rcnt)
	}

	// Soft-delete releases reservation; done/exhausted/stopped/cancel release too!
	if _, err := es.SoftDeleteIntent(winnerIntent.Load(), "operator cancelled"); err != nil {
		t.Fatal(err)
	}
	_ = d.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, winnerIntent.Load()).Scan(&rcnt)
	if rcnt != 0 {
		t.Fatalf("SoftDeleteIntent should release reservation, got %d", rcnt)
	}

	// Expired reservation allows a new intent to reserve cleanly.
	expIntent, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "short ttl",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "xss"}},
		ReservationTTL:  1 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = d.Exec(`UPDATE coverage_reservations SET expires_at = now() - interval '1 minute' WHERE intent_id=$1`, expIntent)
	if _, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "takes over expired",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "xss"}},
	}); err != nil {
		t.Fatalf("expired reservation should not block new intent: %v", err)
	}

	// Test remaining terminal transitions: done, exhausted, stopped, and CancelIntent.
	for _, termState := range []string{"done", "exhausted", "stopped"} {
		iid, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "term " + termState,
			CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "ssrf"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := es.SetIntentState(iid, termState); err != nil {
			t.Fatal(err)
		}
		_ = d.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, iid).Scan(&rcnt)
		if rcnt != 0 {
			t.Fatalf("state %s should release reservation, got %d", termState, rcnt)
		}
	}
	cancelID, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "cancel me",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "ssrf"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := es.CancelIntent(cancelID); err != nil {
		t.Fatal(err)
	}
	_ = d.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, cancelID).Scan(&rcnt)
	if rcnt != 0 {
		t.Fatalf("CancelIntent should cascade delete reservation, got %d", rcnt)
	}
}

func TestDomainCoverageNAApprovalValidationAndHistory(t *testing.T) {
	d := openDomainCovTestDB(t)
	as := d.Assets()
	suffix := fmt.Sprintf("na-appr-%d.test", time.Now().UnixNano())
	task := mustCreateDomainCovTask(t, d, "na-approval", true, true)
	otherTask := mustCreateDomainCovTask(t, d, "na-other", true, true)
	ep := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/static", "", "", "GET", nil, nil, nil, nil, nil, "")
	epBlocked := mustInsertTestAsset(t, d, "endpoint", "blocked."+suffix, suffix, "", "https://blocked."+suffix+"/static", "", "", "GET", nil, nil, nil, nil, nil, "")
	if _, err := as.AddAgentScope(task.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)

	intentID, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "check static endpoints",
		CoverageTargets: []CoverageTarget{
			{AssetID: ep, Domain: "business_logic"},
			{AssetID: ep, Domain: "file_deserialization"},
			{AssetID: ep, Domain: "ssrf"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unanchored N/A proposal must be rejected.
	if _, err := es.RecordFactWithCoverage(RecordFactWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentID, OwnerNodeID: intentID,
		Role: CoverageSourceWorker, Worker: "work#1",
		Summary: "unanchored na", Evidence: "GET /static -> 200 static json", Confidence: "observed",
		AssetIDs: []int64{},
		Claims:   []FactCoverageClaimInput{{AssetID: ep, Domain: "business_logic", Status: CoverageStatusNotApplicable, Reason: "stateless read endpoint"}},
	}); !errors.Is(err, ErrCoverageClaimInvalid) {
		t.Fatalf("expected ErrCoverageClaimInvalid for unanchored N/A proposal, got %v", err)
	}

	// Valid worker N/A proposal remains pending and appears as a gap with claim & evidence IDs.
	factID, err := es.RecordFactWithCoverage(RecordFactWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentID, OwnerNodeID: intentID,
		Role: CoverageSourceWorker, Worker: "work#1",
		Summary: "static json endpoint", Evidence: "GET /static -> 200 immutable config JSON", Confidence: "observed",
		AssetIDs: []int64{ep},
		Claims: []FactCoverageClaimInput{
			{AssetID: ep, Domain: "business_logic", Status: CoverageStatusNotApplicable, Reason: "stateless read-only config endpoint"},
			{AssetID: ep, Domain: "ssrf", Status: CoverageStatusNotApplicable, Reason: "no outbound URL or host parameter"},
		},
	})
	if err != nil {
		t.Fatalf("worker N/A proposal failed: %v", err)
	}
	var blClaimID int64
	if err := d.QueryRow(`SELECT id FROM coverage_claims WHERE task_id=$1 AND asset_id=$2 AND domain='business_logic'`, task.ID, ep).Scan(&blClaimID); err != nil {
		t.Fatal(err)
	}
	if err := es.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}

	beforeSum, err := as.TaskDomainCoverage(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if beforeSum.NotApplicable != 0 || beforeSum.PendingNotApplicable != 2 {
		t.Fatalf("pending N/A must not reduce denominator: %+v", beforeSum)
	}
	beforeGaps, err := as.ListPlannerCoverageGaps(task.ID, CoverageGapFilter{Domain: "business_logic", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	var sawPendingGap bool
	for _, g := range beforeGaps.Gaps {
		if g.AssetID == ep && g.Domain == "business_logic" {
			sawPendingGap = g.Status == CoverageStatusUntested && g.PendingNAApproval &&
				g.PendingNAClaimID != nil && *g.PendingNAClaimID == blClaimID &&
				g.PendingNAEvidenceNodeID != nil && *g.PendingNAEvidenceNodeID == factID
		}
	}
	if !sawPendingGap {
		t.Fatalf("expected pending N/A gap metadata before approval, got %+v", beforeGaps.Gaps)
	}

	// Reject worker actor, weak rationale, blank rationale, cross-task claim, mismatched pair, non-N/A claim, and disabled flag.
	if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
		TaskID: task.ID, ClaimID: blClaimID, ApprovedBy: "work#1", ActorRole: CoverageSourceWorker,
		Reason: "Verified stateless config endpoint",
	}); !errors.Is(err, ErrCoverageClaimInvalid) {
		t.Fatalf("worker approval must fail, got %v", err)
	}
	if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
		TaskID: task.ID, ClaimID: blClaimID, ApprovedBy: "planner", ActorRole: CoverageSourcePlanner, Reason: "ok",
	}); !errors.Is(err, ErrCoverageClaimInvalid) {
		t.Fatalf("weak approval reason must fail, got %v", err)
	}
	for _, blank := range []string{"", "   ", "	\n"} {
		if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
			TaskID: task.ID, ClaimID: blClaimID, ApprovedBy: "planner", ActorRole: CoverageSourcePlanner, Reason: blank,
		}); !errors.Is(err, ErrCoverageClaimInvalid) {
			t.Fatalf("blank approval reason %q must fail with ErrCoverageClaimInvalid, got %v", blank, err)
		}
	}
	if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
		TaskID: otherTask.ID, ClaimID: blClaimID, ApprovedBy: "planner", ActorRole: CoverageSourcePlanner,
		Reason: "Verified stateless config endpoint",
	}); !errors.Is(err, ErrCoverageClaimNotFound) {
		t.Fatalf("cross-task approval must fail with ErrCoverageClaimNotFound, got %v", err)
	}
	if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
		TaskID: task.ID, ClaimID: blClaimID, AssetID: ep, Domain: "xss", ApprovedBy: "planner", ActorRole: CoverageSourcePlanner,
		Reason: "Verified stateless config endpoint",
	}); !errors.Is(err, ErrCoverageClaimInvalid) {
		t.Fatalf("mismatched domain must fail, got %v", err)
	}

	// Disabled flag must reject approval.
	if _, err := d.Exec(`UPDATE tasks SET domain_coverage_enabled=false WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
		TaskID: task.ID, ClaimID: blClaimID, ApprovedBy: "planner", ActorRole: CoverageSourcePlanner,
		Reason: "Verified stateless config endpoint",
	}); !errors.Is(err, ErrCoverageDomainDisabled) {
		t.Fatalf("disabled flag must reject approval with ErrCoverageDomainDisabled, got %v", err)
	}
	if _, err := d.Exec(`UPDATE tasks SET domain_coverage_enabled=true WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}

	// Dismissed evidence node must reject approval.
	dismissFact, err := es.AddNode(KindFact, map[string]any{"summary": "dismissed", "evidence": "GET /static -> 200", "confidence": "observed"}, 5, "confirmed", "work#1", []int64{ep})
	if err != nil {
		t.Fatal(err)
	}
	dismissClaimID, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: task.ID, AssetID: ep, Domain: "file_deserialization", Status: CoverageStatusNotApplicable,
		EvidenceNodeID: &dismissFact, Reason: "no upload handler", Source: CoverageSourceWorker, CreatedBy: "work#1",
		EvidenceText: "GET /static -> 200",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SetNodeState(dismissFact, "dismissed"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
		TaskID: task.ID, ClaimID: dismissClaimID, ApprovedBy: "planner", ActorRole: CoverageSourcePlanner,
		Reason: "Verified no upload handler on the static endpoint",
	}); !errors.Is(err, ErrCoverageClaimInvalid) {
		t.Fatalf("dismissed evidence node must reject approval, got %v", err)
	}

	// Intercepted asset must reject approval with ErrCoverageScopeDenied.
	blockedFact, err := es.AddNode(KindFact, map[string]any{"summary": "blocked host", "evidence": "GET /static -> 200", "confidence": "observed"}, 5, "confirmed", "work#1", []int64{epBlocked})
	if err != nil {
		t.Fatal(err)
	}
	blockedClaimID, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: task.ID, AssetID: epBlocked, Domain: "business_logic", Status: CoverageStatusNotApplicable,
		EvidenceNodeID: &blockedFact, Reason: "read-only static", Source: CoverageSourceWorker, CreatedBy: "work#1",
		EvidenceText: "GET /static -> 200",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note) VALUES ($1, true, 'block', 'exact_domain', $2, 'deny')`, task.ID, "blocked."+suffix); err != nil {
		t.Fatal(err)
	}
	if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
		TaskID: task.ID, ClaimID: blockedClaimID, ApprovedBy: "planner", ActorRole: CoverageSourcePlanner,
		Reason: "Verified read-only static response on the blocked host",
	}); !errors.Is(err, ErrCoverageScopeDenied) {
		t.Fatalf("intercepted asset approval must fail with ErrCoverageScopeDenied, got %v", err)
	}

	// Non-N/A claim (partial) must reject approval.
	partialClaimID, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: task.ID, AssetID: ep, Domain: "xss", Status: CoverageStatusPartial,
		Reason: "tested query param only", Source: CoverageSourceWorker,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
		TaskID: task.ID, ClaimID: partialClaimID, ApprovedBy: "planner", ActorRole: CoverageSourcePlanner,
		Reason: "Verified the remaining query parameters are not applicable",
	}); !errors.Is(err, ErrCoverageClaimInvalid) {
		t.Fatalf("non-N/A claim approval must fail, got %v", err)
	}

	// Valid planner approval preserves proposal evidence/history, reduces denominator, and removes planner gap.
	approved, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
		TaskID: task.ID, ClaimID: blClaimID, ApprovedBy: "planner", ActorRole: CoverageSourcePlanner,
		Reason: "Verified static JSON response has no state-changing workflow",
	})
	if err != nil {
		t.Fatalf("valid ApproveCoverageClaimRecord failed: %v", err)
	}
	if approved.Status != CoverageStatusNotApplicable || approved.Outcome != "" ||
		approved.ApprovalState != CoverageApprovalApproved || approved.ApprovedBy != "planner" || approved.ApprovedAt == nil {
		t.Fatalf("unexpected approved claim state: %+v", approved)
	}
	if approved.EvidenceNodeID == nil || *approved.EvidenceNodeID != factID || approved.Source != CoverageSourceWorker || approved.CreatedBy != "work#1" {
		t.Fatalf("proposal provenance/evidence not preserved: %+v", approved)
	}
	if len(approved.EvidenceHistory) != 1 || approved.EvidenceHistory[0].Reason != "stateless read-only config endpoint" || approved.EvidenceHistory[0].Source != CoverageSourceWorker {
		t.Fatalf("proposal history snapshot not preserved: %+v", approved.EvidenceHistory)
	}

	// Re-approving an already-approved claim must fail without overwriting approved_by.
	if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
		TaskID: task.ID, ClaimID: blClaimID, ApprovedBy: "ARTIFEX", ActorRole: CoverageSourceHuman,
		Reason: "Verified static JSON has no state-changing workflow",
	}); !errors.Is(err, ErrCoverageClaimAlreadyApproved) {
		t.Fatalf("re-approval must fail with ErrCoverageClaimAlreadyApproved, got %v", err)
	}

	afterSum, err := as.TaskDomainCoverage(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterSum.NotApplicable != 1 || afterSum.PendingNotApplicable != 3 { // ssrf + dismissed file_deserialization + blocked host still pending
		t.Fatalf("unexpected summary after 1 approval: %+v", afterSum)
	}
	afterGaps, err := as.ListPlannerCoverageGaps(task.ID, CoverageGapFilter{Domain: "business_logic", Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range afterGaps.Gaps {
		if g.AssetID == ep && g.Domain == "business_logic" {
			t.Fatalf("approved N/A pair must not re-appear as a planner gap: %+v", g)
		}
	}

	// Approval by (AssetID, Domain) without ClaimID also works for human operator.
	approvedByPair, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
		TaskID: task.ID, AssetID: ep, Domain: "ssrf", ApprovedBy: "ARTIFEX", ActorRole: CoverageSourceHuman,
		Reason: "Verified endpoint takes no URL or host input",
	})
	if err != nil {
		t.Fatalf("ApproveCoverageClaimRecord by pair failed: %v", err)
	}
	if approvedByPair.ApprovedBy != "ARTIFEX" || approvedByPair.ApprovalState != CoverageApprovalApproved {
		t.Fatalf("unexpected pair-approved record: %+v", approvedByPair)
	}
}

func TestDomainCoverageReservationRenewalLongRunningAndConcurrentRelease(t *testing.T) {
	if got := EffectiveCoverageReservationTTL(0, 0); got != DefaultCoverageReservationTTL {
		t.Fatalf("unlimited TTL=%v, want %v", got, DefaultCoverageReservationTTL)
	}
	if got := EffectiveCoverageReservationTTL(30*time.Minute, 4*time.Hour); got != DefaultCoverageReservationTTL {
		t.Fatalf("short worker timeout TTL=%v, want %v", got, DefaultCoverageReservationTTL)
	}
	if got := EffectiveCoverageReservationTTL(4*time.Hour, 0); got != 4*time.Hour+15*time.Minute {
		t.Fatalf("4h worker timeout TTL=%v, want 4h15m", got)
	}
	if got := EffectiveCoverageReservationTTL(0, 12*time.Hour); got != MaxCoverageReservationTTL {
		t.Fatalf("12h task timeout TTL=%v, want cap %v", got, MaxCoverageReservationTTL)
	}

	d := openDomainCovTestDB(t)
	as := d.Assets()
	suffix := fmt.Sprintf("renew-%d.test", time.Now().UnixNano())
	task := mustCreateDomainCovTask(t, d, "reservation-renewal", true, true)
	ep := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/long", "", "", "POST", nil, nil, nil, nil, nil, "")
	if _, err := as.AddAgentScope(task.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)

	// Simulate >2h running intent (active, renewed) alongside a stale/dead intent (>2h expired).
	activeIntent, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "long running xss",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "xss"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	staleIntent, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "dead worker sqli",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "injection"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := es.ClaimIntent(activeIntent, "work#1"); err != nil || !claimed {
		t.Fatalf("ClaimIntent active failed: claimed=%v err=%v", claimed, err)
	}
	if _, err := d.Exec(`UPDATE coverage_reservations SET reserved_at = now() - interval '2 hours 30 minutes', expires_at = now() + interval '2 minutes' WHERE intent_id=$1`, activeIntent); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE coverage_reservations SET reserved_at = now() - interval '2 hours 30 minutes', expires_at = now() - interval '30 minutes' WHERE intent_id=$1`, staleIntent); err != nil {
		t.Fatal(err)
	}

	renewed, err := es.RenewIntentReservations(activeIntent, DefaultCoverageReservationTTL)
	if err != nil || renewed != 1 {
		t.Fatalf("RenewIntentReservations active got renewed=%d err=%v", renewed, err)
	}
	var activeReservedAt, activeExpiresAt time.Time
	if err := d.QueryRow(`SELECT reserved_at, expires_at FROM coverage_reservations WHERE intent_id=$1`, activeIntent).Scan(&activeReservedAt, &activeExpiresAt); err != nil {
		t.Fatal(err)
	}
	if activeExpiresAt.Sub(activeReservedAt) < 4*time.Hour {
		t.Fatalf("renewed reservation did not extend past >2h lifetime: reserved=%v expires=%v", activeReservedAt, activeExpiresAt)
	}

	// Active intent stays reserved; stale intent is released and re-reservable without affecting active intent.
	if _, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "dup active xss",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "xss"}},
	}); !errors.Is(err, ErrCoverageReservationConflict) {
		t.Fatalf("expected conflict against renewed >2h active intent, got %v", err)
	}
	if _, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "replace stale sqli",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "injection"}},
	}); err != nil {
		t.Fatalf("stale expired reservation should be released for new intent: %v", err)
	}
	var activeCount int
	_ = d.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, activeIntent).Scan(&activeCount)
	if activeCount != 1 {
		t.Fatalf("purging stale reservation must not touch active reservation, count=%d", activeCount)
	}

	// State transitions (ClaimIntent, CompareAndSetIntentState, SetIntentState) and RenewOpenIntentReservations renew TTL.
	transIntent, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "state transition renew",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "ssrf"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	checkRenewed := func(step string, fn func() error) {
		t.Helper()
		if _, err := d.Exec(`UPDATE coverage_reservations SET expires_at = now() + interval '30 seconds' WHERE intent_id=$1`, transIntent); err != nil {
			t.Fatal(err)
		}
		if err := fn(); err != nil {
			t.Fatalf("%s failed: %v", step, err)
		}
		var exp time.Time
		if err := d.QueryRow(`SELECT expires_at FROM coverage_reservations WHERE intent_id=$1`, transIntent).Scan(&exp); err != nil {
			t.Fatalf("%s missing reservation: %v", step, err)
		}
		if time.Until(exp) < time.Hour+50*time.Minute {
			t.Fatalf("%s did not renew expires_at: remaining=%v", step, time.Until(exp))
		}
	}
	checkRenewed("RenewOpenIntentReservations", func() error {
		n, err := es.RenewOpenIntentReservations(task.ID, DefaultCoverageReservationTTL)
		if err == nil && n < 1 {
			return fmt.Errorf("expected >=1 open intent renewed, got %d", n)
		}
		return err
	})
	checkRenewed("ClaimIntent", func() error {
		ok, err := es.ClaimIntent(transIntent, "work#2")
		if err == nil && !ok {
			return fmt.Errorf("expected ClaimIntent=true")
		}
		return err
	})
	checkRenewed("CompareAndSet running->paused", func() error {
		ok, err := es.CompareAndSetIntentState(transIntent, "running", "paused")
		if err == nil && !ok {
			return fmt.Errorf("expected CAS=true")
		}
		return err
	})
	checkRenewed("CompareAndSet paused->open", func() error {
		ok, err := es.CompareAndSetIntentState(transIntent, "paused", "open")
		if err == nil && !ok {
			return fmt.Errorf("expected CAS=true")
		}
		return err
	})
	checkRenewed("SetIntentState running", func() error {
		return es.SetIntentState(transIntent, "running")
	})

	// RenewOpenIntentReservations must NOT resurrect already-expired open intents.
	deadOpen, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "dead open",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "exposure"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE coverage_reservations SET expires_at = now() - interval '5 minutes' WHERE intent_id=$1`, deadOpen); err != nil {
		t.Fatal(err)
	}
	if _, err := es.RenewOpenIntentReservations(task.ID, DefaultCoverageReservationTTL); err != nil {
		t.Fatal(err)
	}
	var deadExpired bool
	if err := d.QueryRow(`SELECT expires_at <= now() FROM coverage_reservations WHERE intent_id=$1`, deadOpen).Scan(&deadExpired); err != nil || !deadExpired {
		t.Fatalf("RenewOpenIntentReservations must not resurrect expired reservation: expired=%v err=%v", deadExpired, err)
	}

	// Concurrent renewal vs terminal release across every terminal state: zero deadlocks, zero leaked reservations!
	for _, termState := range []string{"done", "blocked", "exhausted", "stopped", "deleted"} {
		iid, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "race " + termState,
			CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "access_control"}},
		})
		if err != nil {
			t.Fatalf("create race intent %s: %v", termState, err)
		}
		if ok, err := es.ClaimIntent(iid, "work#race"); err != nil || !ok {
			t.Fatalf("claim race intent %s: ok=%v err=%v", termState, ok, err)
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		for r := 0; r < 6; r++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for iter := 0; iter < 15; iter++ {
					if _, err := es.RenewIntentReservations(iid, DefaultCoverageReservationTTL); err != nil {
						t.Errorf("concurrent RenewIntentReservations (%s): %v", termState, err)
						return
					}
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if termState == "deleted" {
				if _, err := es.SoftDeleteIntent(iid, "operator stop"); err != nil {
					t.Errorf("concurrent SoftDeleteIntent: %v", err)
				}
			} else {
				if ok, err := es.CompareAndSetIntentState(iid, "running", termState); err != nil || !ok {
					t.Errorf("concurrent terminal transition %s: ok=%v err=%v", termState, ok, err)
				}
			}
		}()
		close(start)
		wg.Wait()

		var leftover int
		_ = d.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, iid).Scan(&leftover)
		if leftover != 0 {
			t.Fatalf("terminal state %s leaked %d reservations under concurrent renewal", termState, leftover)
		}
		if n, err := es.RenewIntentReservations(iid, DefaultCoverageReservationTTL); err != nil || n != 0 {
			t.Fatalf("post-terminal renewal for %s should be no-op, got n=%d err=%v", termState, n, err)
		}
	}
}

func TestDomainCoverageNAReapprovalPreservesApprovalState(t *testing.T) {
	d := openDomainCovTestDB(t)
	as := d.Assets()
	suffix := fmt.Sprintf("na-version-%d.test", time.Now().UnixNano())
	task := mustCreateDomainCovTask(t, d, "na-versioning", true, true)
	ep := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/static", "", "", "GET", nil, nil, nil, nil, nil, "")
	if _, err := as.AddAgentScope(task.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)

	intentA, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "static surface A",
		CoverageTargets: []CoverageTarget{
			{AssetID: ep, Domain: "business_logic"},
			{AssetID: ep, Domain: "file_deserialization"},
			{AssetID: ep, Domain: "ssrf"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	intentB, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "static surface B",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "exposure"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	recordNA := func(intentID int64, domain, reason string) int64 {
		t.Helper()
		factID, err := es.RecordFactWithCoverage(RecordFactWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentID, OwnerNodeID: intentID,
			Role: CoverageSourceWorker, Worker: "work#1",
			Summary: "static surface for " + domain, Evidence: "GET /static -> 200 immutable JSON", Confidence: "observed",
			AssetIDs: []int64{ep},
			Claims:   []FactCoverageClaimInput{{AssetID: ep, Domain: domain, Status: CoverageStatusNotApplicable, Reason: reason}},
		})
		if err != nil {
			t.Fatalf("worker N/A proposal (%s): %v", domain, err)
		}
		return factID
	}
	claimIDFor := func(domain string) int64 {
		t.Helper()
		var id int64
		if err := d.QueryRow(`SELECT id FROM coverage_claims WHERE task_id=$1 AND asset_id=$2 AND domain=$3`, task.ID, ep, domain).Scan(&id); err != nil {
			t.Fatalf("claim id (%s): %v", domain, err)
		}
		return id
	}
	approve := func(claimID int64, note string) {
		t.Helper()
		if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
			TaskID: task.ID, ClaimID: claimID, ApprovedBy: "planner", ActorRole: CoverageSourcePlanner, Reason: note,
		}); err != nil {
			t.Fatalf("approve claim %d: %v", claimID, err)
		}
	}
	claimFor := func(domain string) CoverageClaimRecord {
		t.Helper()
		page, err := as.ListCoverageClaims(task.ID, CoverageClaimFilter{Domain: domain})
		if err != nil {
			t.Fatalf("list claims (%s): %v", domain, err)
		}
		for _, c := range page.Claims {
			if c.AssetID == ep && c.Domain == domain && !c.Inherited {
				return c
			}
		}
		t.Fatalf("claim for (%d, %s) not found: %+v", ep, domain, page.Claims)
		return CoverageClaimRecord{}
	}
	summary := func() *DomainCoverageSummary {
		t.Helper()
		sum, err := as.TaskDomainCoverage(task.ID)
		if err != nil {
			t.Fatalf("summary: %v", err)
		}
		return sum
	}
	lastHistory := func(domain string) CoverageClaimHistoryEntry {
		t.Helper()
		rec := claimFor(domain)
		if len(rec.EvidenceHistory) == 0 {
			t.Fatalf("expected history entries for (%d, %s)", ep, domain)
		}
		return rec.EvidenceHistory[len(rec.EvidenceHistory)-1]
	}

	// (a) Worker re-proposes N/A with a new fact and reason after planner approval.
	const (
		blReason = "stateless read-only config endpoint"
		blNote   = "Verified static JSON has no state-changing workflow"
	)
	firstFact := recordNA(intentA, "business_logic", blReason)
	approve(claimIDFor("business_logic"), blNote)
	beforeRepro := summary()
	secondFact := recordNA(intentA, "business_logic", "revisited after approval: POST /static rejected with 405")

	reproposed := claimFor("business_logic")
	if reproposed.Status != CoverageStatusNotApplicable || reproposed.ApprovalState != CoverageApprovalApproved {
		t.Fatalf("re-proposal must preserve approved N/A state: %+v", reproposed)
	}
	if reproposed.ApprovedBy != "planner" || reproposed.ApprovedAt == nil {
		t.Fatalf("re-proposal must preserve approver fields: %+v", reproposed)
	}
	if reproposed.EvidenceNodeID == nil || *reproposed.EvidenceNodeID != firstFact {
		t.Fatalf("re-proposal must preserve the original evidence node %d, got %+v", firstFact, reproposed.EvidenceNodeID)
	}
	if reproposed.Reason != blReason+" | Approved: "+blNote {
		t.Fatalf("re-proposal must preserve the approved reason, got %q", reproposed.Reason)
	}
	if reproposed.AttemptCount != 2 {
		t.Fatalf("re-proposal should bump attempt_count to 2, got %d", reproposed.AttemptCount)
	}
	if len(reproposed.EvidenceHistory) != 2 {
		t.Fatalf("expected proposed + reproposal history, got %+v", reproposed.EvidenceHistory)
	}
	if e := reproposed.EvidenceHistory[0]; e.Action != "proposed" || e.ApprovalState != CoverageApprovalPending || e.Reason != blReason {
		t.Fatalf("unexpected proposed history entry: %+v", e)
	}
	if e := reproposed.EvidenceHistory[1]; e.Action != "reproposal_while_approved" ||
		e.Status != CoverageStatusNotApplicable || e.EvidenceNodeID == nil || *e.EvidenceNodeID != secondFact ||
		e.Reason != "revisited after approval: POST /static rejected with 405" ||
		e.ApprovalState != CoverageApprovalPending || e.Source != CoverageSourceWorker || e.CreatedBy != "work#1" {
		t.Fatalf("unexpected reproposal history entry: %+v", e)
	}
	afterRepro := summary()
	if afterRepro.NotApplicable != beforeRepro.NotApplicable || afterRepro.PendingNotApplicable != beforeRepro.PendingNotApplicable || afterRepro.Untested != beforeRepro.Untested {
		t.Fatalf("re-proposal must not change the denominator: before=%+v after=%+v", beforeRepro, afterRepro)
	}

	// (b) Idempotent worker re-proposal with the same fact and reason is a strict no-op.
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: task.ID, AssetID: ep, Domain: "business_logic", Status: CoverageStatusNotApplicable,
		EvidenceNodeID: &firstFact, Reason: blReason, Source: CoverageSourceWorker, CreatedBy: "work#1",
		EvidenceText: "GET /static -> 200 immutable JSON",
	}); err != nil {
		t.Fatalf("idempotent re-proposal failed: %v", err)
	}
	idempotent := claimFor("business_logic")
	if idempotent.AttemptCount != 2 || len(idempotent.EvidenceHistory) != 2 {
		t.Fatalf("idempotent re-proposal must not bump attempts/history: %+v", idempotent)
	}
	if idempotent.ApprovalState != CoverageApprovalApproved || idempotent.ApprovedBy != "planner" {
		t.Fatalf("idempotent re-proposal must preserve approval: %+v", idempotent)
	}

	// (c) Superseding an approved N/A claim records the approval revocation.
	recordNA(intentA, "file_deserialization", "no upload handler or body parser")
	approve(claimIDFor("file_deserialization"), "Verified no multipart or binary parser is reachable")
	beforeCovered := summary()
	if _, err := es.RecordFactWithCoverage(RecordFactWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, IntentID: intentA, OwnerNodeID: intentA,
		Role: CoverageSourceWorker, Worker: "work#1",
		Summary: "static endpoint probed with upload payloads", Evidence: "POST /static multipart -> 405", Confidence: "observed",
		AssetIDs: []int64{ep},
		Claims: []FactCoverageClaimInput{{
			AssetID: ep, Domain: "file_deserialization", Status: CoverageStatusCovered, Outcome: CoverageOutcomeNoIssue,
			Method: "POST /static with multipart and serialized body payloads",
			Reason: "Full negative probe replaced the not_applicable assumption",
		}},
	}); err != nil {
		t.Fatalf("covered supersede failed: %v", err)
	}
	coveredRec := claimFor("file_deserialization")
	if coveredRec.Status != CoverageStatusCovered || coveredRec.ApprovedBy != "" || coveredRec.ApprovedAt != nil {
		t.Fatalf("covered supersede must revoke the approval: %+v", coveredRec)
	}
	if e := lastHistory("file_deserialization"); e.Action != "approval_revoked" || e.ApprovedBy != "planner" ||
		e.ApprovedAt == nil || e.RevokedBy != "work#1" || e.RevokedAt == nil ||
		e.RevokeReason != "Full negative probe replaced the not_applicable assumption" {
		t.Fatalf("unexpected approval_revoked history entry: %+v", e)
	}
	afterCovered := summary()
	if afterCovered.Covered != beforeCovered.Covered+1 || afterCovered.NotApplicable != beforeCovered.NotApplicable-1 {
		t.Fatalf("covered supersede should move the pair out of not_applicable: before=%+v after=%+v", beforeCovered, afterCovered)
	}

	// Partial supersede records the same revocation shape with the partial reason.
	recordNA(intentA, "ssrf", "no outbound URL or host parameter")
	approve(claimIDFor("ssrf"), "Verified no server-side URL fetch on this static route")
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: task.ID, AssetID: ep, Domain: "ssrf", Status: CoverageStatusPartial,
		Reason: "Only the ?next= parameter was probed for server-side fetch",
		Source: CoverageSourceWorker, CreatedBy: "work#1",
	}); err != nil {
		t.Fatalf("partial supersede failed: %v", err)
	}
	if e := lastHistory("ssrf"); e.Action != "approval_revoked" || e.ApprovalState != CoverageApprovalApproved ||
		e.RevokedBy != "work#1" || e.RevokeReason != "Only the ?next= parameter was probed for server-side fetch" {
		t.Fatalf("unexpected partial approval_revoked entry: %+v", e)
	}

	// Planner N/A supersede keeps the pair approved while versioning the old approval.
	recordNA(intentB, "exposure", "header-only exposure handled elsewhere")
	approve(claimIDFor("exposure"), "Verified no secrets in the static response")
	beforeSupersede := summary()
	newExposureFact, err := es.AddNode(KindFact, map[string]any{"summary": "headers reviewed", "evidence": "GET /static headers enumerated", "confidence": "observed"}, 5, "confirmed", "planner", []int64{ep})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: task.ID, AssetID: ep, Domain: "exposure", Status: CoverageStatusNotApplicable,
		EvidenceNodeID: &newExposureFact, Reason: "Planner re-review confirms only standard response headers",
		EvidenceText: "GET /static headers enumerated",
		Source:       CoverageSourcePlanner, ApprovedBy: "planner2", CreatedBy: "planner2",
	}); err != nil {
		t.Fatalf("planner N/A supersede failed: %v", err)
	}
	superseded := claimFor("exposure")
	if superseded.ApprovalState != CoverageApprovalApproved || superseded.ApprovedBy != "planner2" || superseded.ApprovedAt == nil {
		t.Fatalf("planner N/A supersede must keep the pair approved by the new actor: %+v", superseded)
	}
	if e := lastHistory("exposure"); e.Action != "approval_superseded" || e.ApprovedBy != "planner" ||
		e.ApprovedAt == nil || e.RevokedBy != "planner2" || e.RevokedAt == nil ||
		e.RevokeReason != "Planner re-review confirms only standard response headers" {
		t.Fatalf("unexpected approval_superseded history entry: %+v", e)
	}
	afterSupersede := summary()
	if afterSupersede.NotApplicable != beforeSupersede.NotApplicable || afterSupersede.PendingNotApplicable != beforeSupersede.PendingNotApplicable {
		t.Fatalf("N/A supersede must not change the denominator: before=%+v after=%+v", beforeSupersede, afterSupersede)
	}
}

func TestDomainCoverageReservationReacquisitionAfterExpiryPurge(t *testing.T) {
	d := openDomainCovTestDB(t)
	as := d.Assets()
	suffix := fmt.Sprintf("reacq-%d.test", time.Now().UnixNano())
	task := mustCreateDomainCovTask(t, d, "reservation-reacquisition", true, true)
	ep := mustInsertTestAsset(t, d, "endpoint", suffix, suffix, "", "https://"+suffix+"/api", "", "", "POST", nil, nil, nil, nil, nil, "")
	if _, err := as.AddAgentScope(task.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	es := d.Exploration(task.ExplorationID)
	createIntent := func(summary, domain string) int64 {
		t.Helper()
		id, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: summary,
			CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: domain}},
		})
		if err != nil {
			t.Fatalf("create intent (%s): %v", summary, err)
		}
		return id
	}
	reservationCount := func(intentID int64) int {
		t.Helper()
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, intentID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	pairCount := func(domain string) int {
		t.Helper()
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE task_id=$1 AND asset_id=$2 AND domain=$3`, task.ID, ep, domain).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// (a) A queued open intent loses its reservation after the TTL; ClaimIntent reacquires it.
	queued := createIntent("queued xss", "xss")
	if _, err := d.Exec(`UPDATE coverage_reservations SET expires_at = now() - interval '3 hours' WHERE intent_id=$1`, queued); err != nil {
		t.Fatal(err)
	}
	createIntent("purge sibling auth", "authentication")
	if n := reservationCount(queued); n != 0 {
		t.Fatalf("expired queued reservation should be purged by a sibling intent, got %d rows", n)
	}
	if ok, err := es.ClaimIntent(queued, "work#1"); err != nil || !ok {
		t.Fatalf("ClaimIntent after purge failed: ok=%v err=%v", ok, err)
	}
	if n := reservationCount(queued); n != 1 {
		t.Fatalf("ClaimIntent must reacquire the purged reservation, got %d rows", n)
	}
	var reacquiredValid bool
	if err := d.QueryRow(`SELECT expires_at > now() FROM coverage_reservations WHERE intent_id=$1`, queued).Scan(&reacquiredValid); err != nil || !reacquiredValid {
		t.Fatalf("reacquired reservation must be unexpired: valid=%v err=%v", reacquiredValid, err)
	}
	if _, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "duplicate xss",
		CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "xss"}},
	}); !errors.Is(err, ErrCoverageReservationConflict) {
		t.Fatalf("duplicate reservation after reacquisition must conflict, got %v", err)
	}

	// (b) SetIntentState reacquires a free pair, but never steals a pair held by an active intent.
	freeIntent := createIntent("state reacquire injection", "injection")
	if _, err := d.Exec(`DELETE FROM coverage_reservations WHERE intent_id=$1`, freeIntent); err != nil {
		t.Fatal(err)
	}
	if err := es.SetIntentState(freeIntent, "open"); err != nil {
		t.Fatalf("SetIntentState reacquire failed: %v", err)
	}
	if n := reservationCount(freeIntent); n != 1 {
		t.Fatalf("SetIntentState must reacquire a free reservation, got %d rows", n)
	}

	loser := createIntent("loser ssrf", "ssrf")
	if _, err := d.Exec(`DELETE FROM coverage_reservations WHERE intent_id=$1`, loser); err != nil {
		t.Fatal(err)
	}
	holder := createIntent("holder ssrf", "ssrf")
	var holderExpires time.Time
	if err := d.QueryRow(`SELECT expires_at FROM coverage_reservations WHERE intent_id=$1`, holder).Scan(&holderExpires); err != nil {
		t.Fatal(err)
	}
	if ok, err := es.ClaimIntent(loser, "work#2"); err != nil || !ok {
		t.Fatalf("ClaimIntent loser failed: ok=%v err=%v", ok, err)
	}
	if n := reservationCount(loser); n != 0 {
		t.Fatalf("ClaimIntent must not steal an actively held reservation, got %d rows", n)
	}
	if err := es.SetIntentState(loser, "paused"); err != nil {
		t.Fatalf("SetIntentState loser failed: %v", err)
	}
	if n := reservationCount(loser); n != 0 {
		t.Fatalf("SetIntentState must not steal an actively held reservation, got %d rows", n)
	}
	var holderExpiresAfter time.Time
	if err := d.QueryRow(`SELECT expires_at FROM coverage_reservations WHERE intent_id=$1`, holder).Scan(&holderExpiresAfter); err != nil {
		t.Fatalf("active holder reservation was overwritten: %v", err)
	}
	if !holderExpiresAfter.Equal(holderExpires) {
		t.Fatalf("active holder reservation expiry changed: before=%v after=%v", holderExpires, holderExpiresAfter)
	}

	// (c) Concurrent ClaimIntent on an expired intent vs duplicate creates: no deadlocks, one row, siblings untouched.
	sibling := createIntent("sibling access_control", "access_control")
	if _, err := d.Exec(`UPDATE coverage_reservations SET expires_at = now() + interval '2 hours' WHERE intent_id=$1`, sibling); err != nil {
		t.Fatal(err)
	}
	racer := createIntent("racer exposure", "exposure")
	// Expire and drop the row so ClaimIntent must reacquire (renewed==0) while duplicates race it.
	if _, err := d.Exec(`UPDATE coverage_reservations SET expires_at = now() - interval '3 hours' WHERE intent_id=$1`, racer); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM coverage_reservations WHERE intent_id=$1`, racer); err != nil {
		t.Fatal(err)
	}

	const duplicators = 6
	start := make(chan struct{})
	var wg sync.WaitGroup
	var conflicts atomic.Int32
	var unexpected atomic.Int32
	var errMu sync.Mutex
	var firstErr error
	recordErr := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		if ok, err := es.ClaimIntent(racer, "work#race"); err != nil {
			unexpected.Add(1)
			recordErr(fmt.Errorf("ClaimIntent racer: %w", err))
		} else if !ok {
			unexpected.Add(1)
			recordErr(errors.New("ClaimIntent racer unexpectedly returned false"))
		}
	}()
	for i := 0; i < duplicators; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			if _, err := es.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
				TaskID: task.ID, ExplorationID: task.ExplorationID,
				Summary:         fmt.Sprintf("duplicate exposure %d", idx),
				CoverageTargets: []CoverageTarget{{AssetID: ep, Domain: "exposure"}},
			}); err != nil {
				if errors.Is(err, ErrCoverageReservationConflict) {
					conflicts.Add(1)
					return
				}
				unexpected.Add(1)
				recordErr(fmt.Errorf("duplicate %d: %w", idx, err))
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if unexpected.Load() != 0 {
		t.Fatalf("unexpected concurrency errors (possible deadlock): %v", firstErr)
	}
	if n := pairCount("exposure"); n != 1 {
		t.Fatalf("concurrent reacquisition must leave exactly 1 reservation row, got %d", n)
	}
	if conflicts.Load() != duplicators && conflicts.Load() != duplicators-1 {
		t.Fatalf("unexpected duplicate conflict count: %d of %d", conflicts.Load(), duplicators)
	}
	var siblingValid bool
	if err := d.QueryRow(`SELECT expires_at > now() FROM coverage_reservations WHERE intent_id=$1`, sibling).Scan(&siblingValid); err != nil || !siblingValid {
		t.Fatalf("expiry purge must leave active sibling reservations untouched: valid=%v err=%v", siblingValid, err)
	}
	var siblingRows int
	if err := d.QueryRow(`SELECT count(*) FROM coverage_reservations WHERE intent_id=$1`, sibling).Scan(&siblingRows); err != nil || siblingRows != 1 {
		t.Fatalf("sibling reservation lost during concurrent purge: rows=%d err=%v", siblingRows, err)
	}
}

func TestDomainCoverageNewTaskDefaultAndStoredFalsePreserved(t *testing.T) {
	d := openDomainCovTestDB(t)
	as := d.Assets()

	// Omitting both switches on a new task defaults asset + domain coverage ON.
	defaultTask, err := d.CreateTaskWithOptions("default-domain-on", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(defaultTask.ID) })
	if !defaultTask.CoverageEnabled || !defaultTask.DomainCoverageEnabled {
		t.Fatalf("new task defaults = (%v,%v), want (true,true)", defaultTask.CoverageEnabled, defaultTask.DomainCoverageEnabled)
	}
	storedDefault, err := d.GetTask(defaultTask.ID)
	if err != nil || storedDefault == nil || !storedDefault.DomainCoverageEnabled {
		t.Fatalf("stored default task: %+v err=%v", storedDefault, err)
	}
	if !as.DomainCoverageEnabled(defaultTask.ID) {
		t.Fatal("effective domain coverage must be enabled for new task default")
	}

	// Explicit false persists and disables the effective switch.
	offTask, err := d.CreateTaskWithOptions("explicit-domain-off", "goal", TaskCreateOptions{DomainCoverageEnabled: boolPtr(false)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(offTask.ID) })
	if !offTask.CoverageEnabled || offTask.DomainCoverageEnabled {
		t.Fatalf("explicit false task flags = (%v,%v), want (true,false)", offTask.CoverageEnabled, offTask.DomainCoverageEnabled)
	}
	if as.DomainCoverageEnabled(offTask.ID) {
		t.Fatal("effective domain coverage must stay disabled for explicit false")
	}

	// coverage_enabled=false alone forces domain coverage off without needing an explicit false.
	noCoverageTask, err := d.CreateTaskWithOptions("coverage-disabled", "goal", TaskCreateOptions{CoverageEnabled: boolPtr(false)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(noCoverageTask.ID) })
	if noCoverageTask.CoverageEnabled || noCoverageTask.DomainCoverageEnabled {
		t.Fatalf("coverage-disabled task flags = (%v,%v), want (false,false)", noCoverageTask.CoverageEnabled, noCoverageTask.DomainCoverageEnabled)
	}
	if as.DomainCoverageEnabled(noCoverageTask.ID) {
		t.Fatal("coverage_enabled=false must disable effective domain coverage")
	}
	if _, err := d.CreateTaskWithOptions("contradictory", "goal", TaskCreateOptions{CoverageEnabled: boolPtr(false), DomainCoverageEnabled: boolPtr(true)}); !errors.Is(err, ErrDomainCoverageRequiresCoverage) {
		t.Fatalf("contradictory flags must fail with ErrDomainCoverageRequiresCoverage, got %v", err)
	}

	// Schema default is true, but re-applying schema must not backfill existing stored false rows.
	var columnDefault string
	if err := d.QueryRow(`SELECT column_default FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='tasks' AND column_name='domain_coverage_enabled'`).Scan(&columnDefault); err != nil || columnDefault != "true" {
		t.Fatalf("domain_coverage_enabled schema default = %q err=%v, want true", columnDefault, err)
	}
	if _, err := d.Exec(`UPDATE tasks SET domain_coverage_enabled=false WHERE id=$1`, defaultTask.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(schemaSQL); err != nil {
		t.Fatalf("re-apply schema: %v", err)
	}
	preserved, err := d.GetTask(defaultTask.ID)
	if err != nil || preserved == nil || preserved.DomainCoverageEnabled {
		t.Fatalf("stored false must survive schema re-apply: %+v err=%v", preserved, err)
	}
	if as.DomainCoverageEnabled(defaultTask.ID) {
		t.Fatal("stored false task must remain effectively disabled after schema re-apply")
	}
	stillOff, err := d.GetTask(offTask.ID)
	if err != nil || stillOff == nil || stillOff.DomainCoverageEnabled {
		t.Fatalf("explicit false task must remain disabled: %+v err=%v", stillOff, err)
	}
}
