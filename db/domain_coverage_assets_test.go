package db

import (
	"fmt"
	"testing"
	"time"
)

func TestAssetCoverageSummariesAndDetailLargeScopeAndSemantics(t *testing.T) {
	d := openDomainCovTestDB(t)
	srcTask := mustCreateDomainCovTask(t, d, "asset-cov-src", true, true)
	tk := mustCreateDomainCovTask(t, d, "asset-cov-main", true, true, srcTask.ID)
	as := d.Assets()

	suffix := fmt.Sprintf("acov-%d.test", time.Now().UnixNano())
	if _, err := as.AddAgentScope(tk.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(srcTask.ID, "root_domain", suffix, "test", "manual"); err != nil {
		t.Fatal(err)
	}

	// Create 135 endpoints (135 * 8 = 1,080 applicable pairs > 1,000) to exceed >20 assets and >1000 pairs.
	const totalEndpoints = 135
	epIDs := make([]int64, totalEndpoints)
	for i := 0; i < totalEndpoints; i++ {
		epIDs[i] = mustInsertTestAsset(
			t, d, "endpoint", suffix, suffix, "",
			fmt.Sprintf("https://%s/api/v1/item-%03d", suffix, i),
			"", "", "GET", nil, nil, nil, nil, nil, "",
		)
	}

	// Out-of-scope asset anchored to a fact node must NOT enter declared domain coverage.
	outOfScopeEp := mustInsertTestAsset(
		t, d, "endpoint", "outside-"+suffix, "outside-"+suffix, "",
		fmt.Sprintf("https://outside-%s/hidden", suffix),
		"", "", "GET", nil, nil, nil, nil, nil, "",
	)

	store := d.Exploration(tk.ExplorationID)
	srcStore := d.Exploration(srcTask.ExplorationID)
	if _, err := store.AddNode(KindFact, map[string]any{"summary": "anchored out-of-scope", "evidence": "200 OK", "confidence": "observed"}, 5, "confirmed", "worker", []int64{outOfScopeEp}); err != nil {
		t.Fatal(err)
	}

	addFact := func(st *ExplorationStore, assetID int64, summary string) int64 {
		id, err := st.AddNode(KindFact, map[string]any{"summary": summary, "evidence": "GET -> 200", "confidence": "observed"}, 5, "confirmed", "worker", []int64{assetID})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	addFinding := func(st *ExplorationStore, assetID int64, summary string) int64 {
		id, err := st.AddNode(KindFinding, map[string]any{"summary": summary, "evidence": "PoC", "confidence": "confirmed"}, 9, "confirmed", "worker", []int64{assetID})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	// Asset 0: in_flight (1 covered + 1 active reservation on xss).
	f0 := addFact(store, epIDs[0], "auth checked")
	intent0, err := store.CreateIntentWithCoverage(CreateIntentWithCoverageInput{
		TaskID: tk.ID, ExplorationID: tk.ExplorationID, Summary: "probe xss on item-000",
		CoverageTargets: []CoverageTarget{{AssetID: epIDs[0], Domain: "xss"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: tk.ID, AssetID: epIDs[0], Domain: "authentication", Status: CoverageStatusCovered,
		Outcome: CoverageOutcomeNoIssue, EvidenceNodeID: &f0, IntentID: &intent0,
		Method: "unauthenticated probe", Source: CoverageSourceWorker, EvidenceText: "401", Confidence: "observed",
	}); err != nil {
		t.Fatal(err)
	}

	// Asset 1: blocked (all retryable: 2 blocked domains with past blocked_until).
	past := time.Now().Add(-15 * time.Minute)
	future := time.Now().Add(2 * time.Hour)
	for _, dom := range []string{"injection", "ssrf"} {
		if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
			TaskID: tk.ID, AssetID: epIDs[1], Domain: dom, Status: CoverageStatusBlocked,
			Reason: "WAF 429 cooldown expired", BlockedUntil: &past, Source: CoverageSourceWorker,
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Asset 2: blocked (mixed retry: 1 retryable past + 1 active future).
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: tk.ID, AssetID: epIDs[2], Domain: "injection", Status: CoverageStatusBlocked,
		Reason: "past cooldown", BlockedUntil: &past, Source: CoverageSourceWorker,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: tk.ID, AssetID: epIDs[2], Domain: "xss", Status: CoverageStatusBlocked,
		Reason: "still cooling down", BlockedUntil: &future, Source: CoverageSourceWorker,
	}); err != nil {
		t.Fatal(err)
	}

	// Asset 3: covered (6 covered incl. 1 inherited finding overriding local partial + 2 approved N/A -> denom=6, covered=6).
	srcFind3 := addFinding(srcStore, epIDs[3], "JWT alg none accepted")
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: srcTask.ID, AssetID: epIDs[3], Domain: "authentication", Status: CoverageStatusCovered,
		Outcome: CoverageOutcomeFinding, EvidenceNodeID: &srcFind3,
		Method: "forged JWT token", Source: CoverageSourceWorker, EvidenceText: "200 admin", Confidence: "confirmed",
	}); err != nil {
		t.Fatal(err)
	}
	// Local partial on same domain creates a 2nd claim record on authentication while inherited covered wins!
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: tk.ID, AssetID: epIDs[3], Domain: "authentication", Status: CoverageStatusPartial,
		Reason: "local partial superseded by inherited covered", Source: CoverageSourceWorker,
	}); err != nil {
		t.Fatal(err)
	}
	f3 := addFact(store, epIDs[3], "tested remaining domains")
	for _, dom := range []string{"access_control", "injection", "xss", "ssrf", "business_logic"} {
		if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
			TaskID: tk.ID, AssetID: epIDs[3], Domain: dom, Status: CoverageStatusCovered,
			Outcome: CoverageOutcomeNoIssue, EvidenceNodeID: &f3,
			Method: "verified " + dom, Source: CoverageSourceWorker, EvidenceText: "safe", Confidence: "observed",
		}); err != nil {
			t.Fatal(err)
		}
	}
	for _, dom := range []string{"file_deserialization", "exposure"} {
		cid, err := as.UpsertCoverageClaim(CoverageClaimInput{
			TaskID: tk.ID, AssetID: epIDs[3], Domain: dom, Status: CoverageStatusNotApplicable,
			EvidenceNodeID: &f3, Reason: "no upload or exposure surface on static endpoint",
			Source: CoverageSourceWorker, EvidenceText: "static",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
			TaskID: tk.ID, ClaimID: cid, ApprovedBy: "reviewer", ActorRole: CoverageSourceHuman,
			Reason: "Confirmed endpoint has no upload or exposure surface",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Asset 4: all 8 applicable domains approved N/A -> state = not_applicable (denom=0, approved_na=8).
	f4 := addFact(store, epIDs[4], "static redirect")
	for _, dom := range bucketDomains["endpoint8"] {
		cid, err := as.UpsertCoverageClaim(CoverageClaimInput{
			TaskID: tk.ID, AssetID: epIDs[4], Domain: dom, Status: CoverageStatusNotApplicable,
			EvidenceNodeID: &f4, Reason: "static 301 redirect with no handler",
			Source: CoverageSourceWorker, EvidenceText: "301",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := as.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
			TaskID: tk.ID, ClaimID: cid, ApprovedBy: "reviewer", ActorRole: CoverageSourceHuman,
			Reason: "Confirmed static 301 redirect only",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Asset 5: only pending N/A -> stays untested (denom=8, pending_na=1, approved_na=0).
	f5 := addFact(store, epIDs[5], "pending na proposal")
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: tk.ID, AssetID: epIDs[5], Domain: "business_logic", Status: CoverageStatusNotApplicable,
		EvidenceNodeID: &f5, Reason: "proposed N/A waiting human approval",
		Source: CoverageSourceWorker, EvidenceText: "ok",
	}); err != nil {
		t.Fatal(err)
	}

	// Assets 6..35 (30 assets, including high-index assets past 1000 pairs!):
	// Each has 1 covered claim and 7 untested domains -> MUST be partial (1/8), NEVER falsely covered!
	for i := 6; i < 36; i++ {
		fi := addFact(store, epIDs[i], fmt.Sprintf("auth probed on %d", i))
		if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
			TaskID: tk.ID, AssetID: epIDs[i], Domain: "authentication", Status: CoverageStatusCovered,
			Outcome: CoverageOutcomeNoIssue, EvidenceNodeID: &fi,
			Method: "auth probe", Source: CoverageSourceWorker, EvidenceText: "401", Confidence: "observed",
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Also make the very last asset (index 134, well past pair #1000) have 1 covered + 7 untested!
	fLast := addFact(store, epIDs[134], "auth probed on last asset")
	if _, err := as.UpsertCoverageClaim(CoverageClaimInput{
		TaskID: tk.ID, AssetID: epIDs[134], Domain: "authentication", Status: CoverageStatusCovered,
		Outcome: CoverageOutcomeNoIssue, EvidenceNodeID: &fLast,
		Method: "auth probe last", Source: CoverageSourceWorker, EvidenceText: "401", Confidence: "observed",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Single bounded request with per_state_limit=24 returns exact state_totals across all 135 assets!
	page, err := as.ListAssetCoverageSummaries(tk.ID, AssetCoverageSummaryFilter{PerStateLimit: 24})
	if err != nil {
		t.Fatalf("ListAssetCoverageSummaries: %v", err)
	}
	if !page.Enabled || page.TotalAssets != totalEndpoints || page.Total != totalEndpoints {
		t.Fatalf("unexpected totals: enabled=%v total_assets=%d total=%d", page.Enabled, page.TotalAssets, page.Total)
	}

	// Expected counts:
	// in_flight=1 (0), blocked=2 (1,2), partial=31 (6..35 + 134), covered=1 (3), not_applicable=1 (4), untested=99 (5 + 36..133).
	wantCounts := map[string]int{
		AssetCoverageStateInFlight:      1,
		AssetCoverageStateBlocked:       2,
		AssetCoverageStatePartial:       31,
		AssetCoverageStateCovered:       1,
		AssetCoverageStateUntested:      99,
		AssetCoverageStateNotApplicable: 1,
	}
	gotTotals := map[string]AssetCoverageStateTotals{}
	var sumApplicable, sumCovered, sumApprovedNA, sumDenom, sumInFlight, sumBlocked, sumRetry, sumPendingNA int
	for _, st := range page.StateTotals {
		gotTotals[st.State] = st
		if st.AssetCount != wantCounts[st.State] {
			t.Fatalf("state %s asset_count=%d, want %d", st.State, st.AssetCount, wantCounts[st.State])
		}
		sumApplicable += st.TotalApplicable
		sumCovered += st.CoveredSum
		sumApprovedNA += st.ApprovedNASum
		sumDenom += st.DenominatorSum
		sumInFlight += st.InFlightSum
		sumBlocked += st.BlockedSum
		sumRetry += st.RetryBlockedSum
		sumPendingNA += st.PendingNASum
	}

	// Exact parity against TaskDomainCoverage across all 1,080 applicable pairs!
	taskSummary, err := as.TaskDomainCoverage(tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sumApplicable != taskSummary.Applicable || sumApplicable != 1080 {
		t.Fatalf("applicable mismatch: state_totals=%d summary=%d", sumApplicable, taskSummary.Applicable)
	}
	if sumCovered != taskSummary.Covered || sumApprovedNA != taskSummary.NotApplicable ||
		sumDenom != taskSummary.Applicable-taskSummary.NotApplicable ||
		sumInFlight != taskSummary.InFlight || sumBlocked != taskSummary.Blocked ||
		sumRetry != taskSummary.RetryBlocked || sumPendingNA != taskSummary.PendingNotApplicable {
		t.Fatalf("state_totals parity mismatch with TaskDomainCoverage: summary=%+v", taskSummary)
	}

	// state_has_more accurately marks partial (31 > 24) and untested (99 > 24).
	if !page.HasMore || !page.StateHasMore[AssetCoverageStatePartial] || !page.StateHasMore[AssetCoverageStateUntested] {
		t.Fatalf("expected has_more on partial and untested: %+v", page.StateHasMore)
	}
	if page.StateHasMore[AssetCoverageStateCovered] || page.StateHasMore[AssetCoverageStateBlocked] {
		t.Fatalf("unexpected has_more on small states: %+v", page.StateHasMore)
	}

	// 2. Paginate through ALL partial assets (31 total) with page_size=12: zero omissions, zero duplicates, item-134 is partial (1/8)!
	seenPartial := map[int64]AssetCoverageSummary{}
	for p := 1; p <= 5; p++ {
		sp, err := as.ListAssetCoverageSummaries(tk.ID, AssetCoverageSummaryFilter{
			State: AssetCoverageStatePartial, Page: p, PageSize: 12,
		})
		if err != nil {
			t.Fatal(err)
		}
		if sp.Total != 31 {
			t.Fatalf("partial total=%d want 31", sp.Total)
		}
		for _, a := range sp.Assets {
			if _, dup := seenPartial[a.AssetID]; dup {
				t.Fatalf("duplicate asset %d on partial page %d", a.AssetID, p)
			}
			seenPartial[a.AssetID] = a
		}
		if !sp.HasMore {
			break
		}
	}
	if len(seenPartial) != 31 {
		t.Fatalf("paginated partial count=%d want 31", len(seenPartial))
	}
	lastAsset, ok := seenPartial[epIDs[134]]
	if !ok {
		t.Fatalf("high-index asset #%d missing from partial group (must not be omitted or falsely covered)", epIDs[134])
	}
	if lastAsset.State != AssetCoverageStatePartial || lastAsset.TotalApplicable != 8 || lastAsset.Denominator != 8 || lastAsset.CoveredCount != 1 || lastAsset.UntestedCount != 7 {
		t.Fatalf("high-index asset summary wrong: %+v", lastAsset)
	}

	// 3. Verify card summary vs sheet detail exact agreement on key assets (0, 1, 2, 3, 4, 5, 134).
	summaryByID := map[int64]AssetCoverageSummary{}
	for _, a := range page.Assets {
		summaryByID[a.AssetID] = a
	}
	summaryByID[epIDs[134]] = lastAsset

	for _, id := range []int64{epIDs[0], epIDs[1], epIDs[2], epIDs[3], epIDs[4], epIDs[5], epIDs[134]} {
		det, err := as.GetAssetCoverageDetail(tk.ID, id)
		if err != nil {
			t.Fatalf("GetAssetCoverageDetail(%d): %v", id, err)
		}
		if !det.Enabled || !det.InScope || det.Summary == nil {
			t.Fatalf("asset %d detail not in scope: %+v", id, det)
		}
		if len(det.Domains) != 8 {
			t.Fatalf("asset %d detail domains len=%d want 8", id, len(det.Domains))
		}
		card := summaryByID[id]
		if card.State != det.Summary.State ||
			card.TotalApplicable != det.Summary.TotalApplicable ||
			card.Denominator != det.Summary.Denominator ||
			card.CoveredCount != det.Summary.CoveredCount ||
			card.PartialCount != det.Summary.PartialCount ||
			card.BlockedCount != det.Summary.BlockedCount ||
			card.RetryBlockedCount != det.Summary.RetryBlockedCount ||
			card.UntestedCount != det.Summary.UntestedCount ||
			card.ApprovedNACount != det.Summary.ApprovedNACount ||
			card.PendingNACount != det.Summary.PendingNACount ||
			card.InFlightCount != det.Summary.InFlightCount ||
			card.ClaimedDomainCount != det.Summary.ClaimedDomainCount ||
			card.ClaimRecordCount != det.Summary.ClaimRecordCount ||
			card.IntentCount != det.Summary.IntentCount ||
			card.EvidenceCount != det.Summary.EvidenceCount ||
			card.FindingDomainCount != det.Summary.FindingDomainCount {
			t.Fatalf("card/sheet mismatch for asset %d:\ncard =%+v\nsheet=%+v", id, card, *det.Summary)
		}
	}

	// Verify specific semantics on asset 1 (all retry), asset 2 (mixed retry), asset 3 (claim records vs claimed domains + finding domain), asset 5 (pending NA).
	if s1 := summaryByID[epIDs[1]]; s1.BlockedCount != 2 || s1.RetryBlockedCount != 2 {
		t.Fatalf("asset 1 expected all-retry 2/2, got %+v", s1)
	}
	if s2 := summaryByID[epIDs[2]]; s2.BlockedCount != 2 || s2.RetryBlockedCount != 1 {
		t.Fatalf("asset 2 expected mixed retry 1/2, got %+v", s2)
	}
	if s3 := summaryByID[epIDs[3]]; s3.State != AssetCoverageStateCovered || s3.Denominator != 6 || s3.CoveredCount != 6 || s3.ApprovedNACount != 2 || s3.ClaimedDomainCount != 8 || s3.ClaimRecordCount != 9 || s3.FindingDomainCount != 1 {
		t.Fatalf("asset 3 counts unexpected: %+v", s3)
	}
	if s5 := summaryByID[epIDs[5]]; s5.State != AssetCoverageStateUntested || s5.Denominator != 8 || s5.PendingNACount != 1 || s5.ApprovedNACount != 0 {
		t.Fatalf("asset 5 pending NA unexpected: %+v", s5)
	}

	// 4. Out-of-scope anchored asset returns InScope=false on detail and is absent from summaries.
	outDet, err := as.GetAssetCoverageDetail(tk.ID, outOfScopeEp)
	if err != nil {
		t.Fatal(err)
	}
	if !outDet.Enabled || outDet.InScope || outDet.Summary != nil || len(outDet.Domains) != 0 {
		t.Fatalf("out-of-scope asset should return InScope=false: %+v", outDet)
	}
}
