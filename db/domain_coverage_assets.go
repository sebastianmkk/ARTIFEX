package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sebastianmkk/artifex/locale"
)

const MaxAPICoveragePerStateLimit = 50

const (
	AssetCoverageStateInFlight      = "in_flight"
	AssetCoverageStateBlocked       = "blocked"
	AssetCoverageStatePartial       = "partial"
	AssetCoverageStateCovered       = "covered"
	AssetCoverageStateUntested      = "untested"
	AssetCoverageStateNotApplicable = "not_applicable"
)

var AssetCoverageStateOrder = []string{
	AssetCoverageStateInFlight,
	AssetCoverageStateBlocked,
	AssetCoverageStatePartial,
	AssetCoverageStateCovered,
	AssetCoverageStateUntested,
	AssetCoverageStateNotApplicable,
}

func ValidAssetCoverageState(state string) bool {
	for _, s := range AssetCoverageStateOrder {
		if s == state {
			return true
		}
	}
	return false
}

func coverageDomainLabel(key string) string {
	if meta, ok := coverageDomainSet[key]; ok {
		return meta.Label
	}
	return key
}

func coverageDomainSortOrder(key string) int {
	if meta, ok := coverageDomainSet[key]; ok {
		return meta.SortOrder
	}
	return 99
}

func domainEffectiveStatusRank(status string) int {
	switch status {
	case "in_flight":
		return 0
	case "retry_blocked":
		return 1
	case "blocked":
		return 2
	case "partial":
		return 3
	case "pending_na":
		return 4
	case "covered":
		return 5
	case "not_applicable":
		return 6
	default:
		return 7
	}
}

func deriveAssetCoverageState(totalApplicable, denominator, covered, partial, blocked, approvedNA, inFlight int) string {
	if inFlight > 0 {
		return AssetCoverageStateInFlight
	}
	if blocked > 0 {
		return AssetCoverageStateBlocked
	}
	if partial > 0 || (covered > 0 && covered < denominator) {
		return AssetCoverageStatePartial
	}
	if denominator > 0 && covered == denominator {
		return AssetCoverageStateCovered
	}
	if totalApplicable > 0 && denominator == 0 && approvedNA > 0 {
		return AssetCoverageStateNotApplicable
	}
	return AssetCoverageStateUntested
}

type AssetCoverageDomainChip struct {
	Domain          string `json:"domain"`
	Label           string `json:"label"`
	BaseStatus      string `json:"base_status"`
	EffectiveStatus string `json:"effective_status"`
	InFlight        bool   `json:"in_flight,omitempty"`
	PendingNA       bool   `json:"pending_na,omitempty"`
	Retryable       bool   `json:"retryable,omitempty"`
}

type AssetCoverageSummary struct {
	AssetID            int64                     `json:"asset_id"`
	AssetType          string                    `json:"asset_type"`
	AssetLabel         string                    `json:"asset_label"`
	State              string                    `json:"state"`
	TotalApplicable    int                       `json:"total_applicable"`
	Denominator        int                       `json:"denominator"`
	CoveredCount       int                       `json:"covered_count"`
	PartialCount       int                       `json:"partial_count"`
	BlockedCount       int                       `json:"blocked_count"`
	RetryBlockedCount  int                       `json:"retry_blocked_count"`
	UntestedCount      int                       `json:"untested_count"`
	ApprovedNACount    int                       `json:"approved_na_count"`
	PendingNACount     int                       `json:"pending_na_count"`
	InFlightCount      int                       `json:"in_flight_count"`
	ClaimedDomainCount int                       `json:"claimed_domain_count"`
	ClaimRecordCount   int                       `json:"claim_record_count"`
	IntentCount        int                       `json:"intent_count"`
	EvidenceCount      int                       `json:"evidence_count"`
	FindingDomainCount int                       `json:"finding_domain_count"`
	Domains            []AssetCoverageDomainChip `json:"domains"`
}

type AssetCoverageStateTotals struct {
	State           string `json:"state"`
	AssetCount      int    `json:"asset_count"`
	TotalApplicable int    `json:"total_applicable"`
	CoveredSum      int    `json:"covered_sum"`
	DenominatorSum  int    `json:"denominator_sum"`
	ApprovedNASum   int    `json:"approved_na_sum"`
	PendingNASum    int    `json:"pending_na_sum"`
	InFlightSum     int    `json:"in_flight_sum"`
	BlockedSum      int    `json:"blocked_sum"`
	RetryBlockedSum int    `json:"retry_blocked_sum"`
}

type AssetCoverageSummaryFilter struct {
	State         string
	Page          int
	PageSize      int
	PerStateLimit int
}

type AssetCoverageSummaryPage struct {
	Enabled       bool                       `json:"enabled"`
	TotalAssets   int                        `json:"total_assets"`
	StateTotals   []AssetCoverageStateTotals `json:"state_totals"`
	Assets        []AssetCoverageSummary     `json:"assets"`
	Total         int                        `json:"total"`
	Page          int                        `json:"page,omitempty"`
	PageSize      int                        `json:"page_size,omitempty"`
	PerStateLimit int                        `json:"per_state_limit,omitempty"`
	HasMore       bool                       `json:"has_more"`
	StateHasMore  map[string]bool            `json:"state_has_more,omitempty"`
}

type AssetCoverageDomainDetail struct {
	Domain                string                `json:"domain"`
	Label                 string                `json:"label"`
	BaseStatus            string                `json:"base_status"`
	EffectiveStatus       string                `json:"effective_status"`
	InFlight              bool                  `json:"in_flight,omitempty"`
	PendingNA             bool                  `json:"pending_na,omitempty"`
	Retryable             bool                  `json:"retryable,omitempty"`
	BlockedUntil          *time.Time            `json:"blocked_until,omitempty"`
	RetryAfter            *time.Time            `json:"retry_after,omitempty"`
	Reason                string                `json:"reason,omitempty"`
	ReservedIntentID      *int64                `json:"reserved_intent_id,omitempty"`
	ReservedIntentSummary string                `json:"reserved_intent_summary,omitempty"`
	ReservedIntentState   string                `json:"reserved_intent_state,omitempty"`
	Claim                 *CoverageClaimRecord  `json:"claim,omitempty"`
	AllClaims             []CoverageClaimRecord `json:"all_claims,omitempty"`
}

type AssetCoverageDetail struct {
	Enabled bool                        `json:"enabled"`
	InScope bool                        `json:"in_scope"`
	AssetID int64                       `json:"asset_id"`
	Summary *AssetCoverageSummary       `json:"summary,omitempty"`
	Domains []AssetCoverageDomainDetail `json:"domains"`
}

const perAssetCoverageCTE = domainCoverageTargetIDsCTE + `,
scoped_assets AS MATERIALIZED (
  SELECT a.id AS asset_id,
         a.type AS asset_type,
         COALESCE(NULLIF(a.url,''), NULLIF(a.domain,''), NULLIF(a.ip,''), NULLIF(a.app_name,''), NULLIF(a.root_domain,''), '') AS asset_label,
         coverage_applicable_domains(
           a.type, a.service_type, a.service_name, a.url, a.method,
           a.port, a.category, a.technologies, a.auth, a.params, a.extra
         ) AS applicable_domains
  FROM domain_target_ids t
  JOIN assets a ON a.id = t.id
),
scoped_claims AS (
  SELECT c.id, c.task_id, c.asset_id, c.domain, c.status,
         COALESCE(c.outcome, '') AS outcome,
         c.intent_id, c.evidence_node_id,
         COALESCE(ev.kind, '') AS evidence_kind,
         c.approved_by, c.approved_at, c.blocked_until, c.updated_at
  FROM coverage_claims c
  JOIN context_tasks ctx ON ctx.task_id = c.task_id
  JOIN scoped_assets sa ON sa.asset_id = c.asset_id
  LEFT JOIN exploration_nodes ev ON ev.id = c.evidence_node_id
  WHERE (c.task_id = $1 OR c.status = 'covered')
    AND c.domain = ANY(sa.applicable_domains)
),
winning_claims AS (
  SELECT DISTINCT ON (asset_id, domain)
         asset_id, domain, id, task_id, status, outcome, evidence_kind,
         approved_by, approved_at, blocked_until
  FROM scoped_claims
  ORDER BY asset_id, domain,
    CASE
      WHEN status = 'covered' THEN 1
      WHEN task_id = $1 AND status = 'not_applicable' AND approved_by IS NOT NULL AND btrim(approved_by) <> '' AND approved_at IS NOT NULL THEN 2
      WHEN task_id = $1 AND status = 'partial' THEN 3
      WHEN task_id = $1 AND status = 'blocked' THEN 4
      WHEN task_id = $1 AND status = 'not_applicable' THEN 5
      ELSE 6
    END ASC,
    (task_id = $1) DESC,
    updated_at DESC,
    id DESC
),
claim_domain_agg AS (
  SELECT asset_id,
         count(*) AS claimed_domain_count,
         count(*) FILTER (WHERE status = 'covered') AS covered_count,
         count(*) FILTER (WHERE task_id = $1 AND status = 'not_applicable' AND approved_by IS NOT NULL AND btrim(approved_by) <> '' AND approved_at IS NOT NULL) AS approved_na_count,
         count(*) FILTER (WHERE task_id = $1 AND status = 'partial') AS partial_count,
         count(*) FILTER (WHERE task_id = $1 AND status = 'blocked') AS blocked_count,
         count(*) FILTER (WHERE task_id = $1 AND status = 'blocked' AND blocked_until IS NOT NULL AND blocked_until <= now()) AS retry_blocked_count,
         count(*) FILTER (WHERE task_id = $1 AND status = 'not_applicable' AND (approved_by IS NULL OR btrim(approved_by) = '' OR approved_at IS NULL)) AS pending_na_count,
         count(*) FILTER (WHERE outcome = 'finding' OR lower(evidence_kind) = 'finding') AS finding_domain_count
  FROM winning_claims
  GROUP BY asset_id
),
claim_record_agg AS (
  SELECT asset_id,
         count(*) AS claim_record_count,
         count(DISTINCT evidence_node_id) FILTER (WHERE evidence_node_id IS NOT NULL AND evidence_node_id > 0) AS evidence_count
  FROM scoped_claims
  GROUP BY asset_id
),
active_res AS (
  SELECT r.asset_id, r.domain, r.intent_id
  FROM coverage_reservations r
  JOIN exploration_nodes n ON n.id = r.intent_id AND n.kind = 'intent' AND n.state IN ('open','running','paused')
  JOIN scoped_assets sa ON sa.asset_id = r.asset_id
  WHERE r.task_id = $1
    AND r.expires_at > now()
    AND r.domain = ANY(sa.applicable_domains)
    AND NOT EXISTS (
      SELECT 1 FROM winning_claims wc
      WHERE wc.asset_id = r.asset_id AND wc.domain = r.domain
        AND (
          wc.status = 'covered'
          OR (wc.task_id = $1 AND wc.status = 'not_applicable' AND wc.approved_by IS NOT NULL AND btrim(wc.approved_by) <> '' AND wc.approved_at IS NOT NULL)
        )
    )
),
res_agg AS (
  SELECT asset_id, count(DISTINCT domain) AS in_flight_count
  FROM active_res
  GROUP BY asset_id
),
intent_agg AS (
  SELECT asset_id, count(DISTINCT intent_id) AS intent_count
  FROM (
    SELECT asset_id, intent_id FROM scoped_claims WHERE intent_id IS NOT NULL AND intent_id > 0
    UNION
    SELECT asset_id, intent_id FROM active_res WHERE intent_id IS NOT NULL AND intent_id > 0
  ) u
  GROUP BY asset_id
),
per_asset AS (
  SELECT sa.asset_id,
         sa.asset_type,
         sa.asset_label,
         sa.applicable_domains,
         COALESCE(cardinality(sa.applicable_domains), 0) AS total_applicable,
         GREATEST(0, COALESCE(cardinality(sa.applicable_domains), 0) - COALESCE(cda.approved_na_count, 0)) AS denominator,
         COALESCE(cda.covered_count, 0) AS covered_count,
         COALESCE(cda.partial_count, 0) AS partial_count,
         COALESCE(cda.blocked_count, 0) AS blocked_count,
         COALESCE(cda.retry_blocked_count, 0) AS retry_blocked_count,
         GREATEST(0, COALESCE(cardinality(sa.applicable_domains), 0)
           - COALESCE(cda.covered_count, 0)
           - COALESCE(cda.approved_na_count, 0)
           - COALESCE(cda.partial_count, 0)
           - COALESCE(cda.blocked_count, 0)) AS untested_count,
         COALESCE(cda.approved_na_count, 0) AS approved_na_count,
         COALESCE(cda.pending_na_count, 0) AS pending_na_count,
         COALESCE(ra.in_flight_count, 0) AS in_flight_count,
         COALESCE(cda.claimed_domain_count, 0) AS claimed_domain_count,
         COALESCE(cra.claim_record_count, 0) AS claim_record_count,
         COALESCE(ia.intent_count, 0) AS intent_count,
         COALESCE(cra.evidence_count, 0) AS evidence_count,
         COALESCE(cda.finding_domain_count, 0) AS finding_domain_count,
         CASE
           WHEN COALESCE(ra.in_flight_count, 0) > 0 THEN 'in_flight'
           WHEN COALESCE(cda.blocked_count, 0) > 0 THEN 'blocked'
           WHEN COALESCE(cda.partial_count, 0) > 0
                OR (COALESCE(cda.covered_count, 0) > 0
                    AND COALESCE(cda.covered_count, 0) < GREATEST(0, COALESCE(cardinality(sa.applicable_domains), 0) - COALESCE(cda.approved_na_count, 0)))
                THEN 'partial'
           WHEN GREATEST(0, COALESCE(cardinality(sa.applicable_domains), 0) - COALESCE(cda.approved_na_count, 0)) > 0
                AND COALESCE(cda.covered_count, 0) = GREATEST(0, COALESCE(cardinality(sa.applicable_domains), 0) - COALESCE(cda.approved_na_count, 0))
                THEN 'covered'
           WHEN COALESCE(cardinality(sa.applicable_domains), 0) > 0
                AND GREATEST(0, COALESCE(cardinality(sa.applicable_domains), 0) - COALESCE(cda.approved_na_count, 0)) = 0
                AND COALESCE(cda.approved_na_count, 0) > 0
                THEN 'not_applicable'
           ELSE 'untested'
         END AS state
  FROM scoped_assets sa
  LEFT JOIN claim_domain_agg cda ON cda.asset_id = sa.asset_id
  LEFT JOIN claim_record_agg cra ON cra.asset_id = sa.asset_id
  LEFT JOIN res_agg ra ON ra.asset_id = sa.asset_id
  LEFT JOIN intent_agg ia ON ia.asset_id = sa.asset_id
)`

const stateRankCaseSQL = `CASE state
  WHEN 'in_flight' THEN 0
  WHEN 'blocked' THEN 1
  WHEN 'partial' THEN 2
  WHEN 'covered' THEN 3
  WHEN 'untested' THEN 4
  WHEN 'not_applicable' THEN 5
  ELSE 6
END`

func newEmptyStateTotals() ([]AssetCoverageStateTotals, map[string]int) {
	totals := make([]AssetCoverageStateTotals, len(AssetCoverageStateOrder))
	idx := make(map[string]int, len(AssetCoverageStateOrder))
	for i, st := range AssetCoverageStateOrder {
		totals[i] = AssetCoverageStateTotals{State: st}
		idx[st] = i
	}
	return totals, idx
}

func EmptyAssetCoverageSummaryPage(page, pageSize, perStateLimit int) *AssetCoverageSummaryPage {
	totals, _ := newEmptyStateTotals()
	return &AssetCoverageSummaryPage{
		Enabled:       false,
		TotalAssets:   0,
		StateTotals:   totals,
		Assets:        []AssetCoverageSummary{},
		Total:         0,
		Page:          page,
		PageSize:      pageSize,
		PerStateLimit: perStateLimit,
		HasMore:       false,
	}
}

// ListAssetCoverageSummaries returns bounded per-asset coverage summaries alongside exact
// server-computed state totals across all declared-scope assets.
func (s *AssetStore) ListAssetCoverageSummaries(taskID int64, f AssetCoverageSummaryFilter) (*AssetCoverageSummaryPage, error) {
	stateFilter := strings.TrimSpace(f.State)
	if stateFilter != "" && !ValidAssetCoverageState(stateFilter) {
		return nil, locale.Errorf("%w: unknown asset coverage state %q", ErrCoverageInvalidFilter, stateFilter)
	}
	if f.PerStateLimit < 0 {
		return nil, locale.Errorf("%w: per_state_limit must be positive", ErrCoverageInvalidFilter)
	}
	perStateLimit := f.PerStateLimit
	if perStateLimit > MaxAPICoveragePerStateLimit {
		perStateLimit = MaxAPICoveragePerStateLimit
	}
	pageNum := f.Page
	if pageNum <= 0 {
		pageNum = 1
	}
	if pageNum > MaxAPICoveragePage {
		return nil, locale.Errorf("%w: page exceeds maximum %d", ErrCoverageInvalidFilter, MaxAPICoveragePage)
	}
	pageSize := f.PageSize
	if pageSize <= 0 {
		pageSize = DefaultAPICoveragePageSize
	}
	if pageSize > MaxAPICoveragePageSize {
		pageSize = MaxAPICoveragePageSize
	}

	totals, idxByState := newEmptyStateTotals()
	out := &AssetCoverageSummaryPage{
		Enabled:     true,
		StateTotals: totals,
		Assets:      []AssetCoverageSummary{},
	}
	if stateFilter != "" && perStateLimit > 0 {
		return nil, locale.Errorf("%w: state and per_state_limit cannot be combined", ErrCoverageInvalidFilter)
	}
	if stateFilter != "" || perStateLimit == 0 {
		out.Page = pageNum
		out.PageSize = pageSize
	} else {
		out.PerStateLimit = perStateLimit
	}

	if s == nil || s.db == nil || taskID <= 0 {
		return out, nil
	}

	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	totRows, err := tx.Query(`WITH `+perAssetCoverageCTE+`
SELECT state,
       count(*),
       COALESCE(sum(total_applicable), 0),
       COALESCE(sum(covered_count), 0),
       COALESCE(sum(denominator), 0),
       COALESCE(sum(approved_na_count), 0),
       COALESCE(sum(pending_na_count), 0),
       COALESCE(sum(in_flight_count), 0),
       COALESCE(sum(blocked_count), 0),
       COALESCE(sum(retry_blocked_count), 0)
FROM per_asset
GROUP BY state`, taskID)
	if err != nil {
		return nil, err
	}
	for totRows.Next() {
		var st AssetCoverageStateTotals
		if err := totRows.Scan(
			&st.State, &st.AssetCount, &st.TotalApplicable, &st.CoveredSum, &st.DenominatorSum,
			&st.ApprovedNASum, &st.PendingNASum, &st.InFlightSum, &st.BlockedSum, &st.RetryBlockedSum,
		); err != nil {
			totRows.Close()
			return nil, err
		}
		if idx, ok := idxByState[st.State]; ok {
			out.StateTotals[idx] = st
		}
		out.TotalAssets += st.AssetCount
	}
	if err := totRows.Err(); err != nil {
		totRows.Close()
		return nil, err
	}
	totRows.Close()

	if stateFilter != "" {
		out.Total = out.StateTotals[idxByState[stateFilter]].AssetCount
	} else {
		out.Total = out.TotalAssets
	}
	if out.Total == 0 {
		return out, nil
	}

	var (
		pageQuery string
		pageArgs  []any
		useLimit  int
	)
	const selectCols = `
SELECT asset_id, asset_type, asset_label, state,
       total_applicable, denominator, covered_count, partial_count,
       blocked_count, retry_blocked_count, untested_count,
       approved_na_count, pending_na_count, in_flight_count,
       claimed_domain_count, claim_record_count, intent_count,
       evidence_count, finding_domain_count,
       COALESCE(array_to_json(applicable_domains)::text, '[]')`

	switch {
	case stateFilter != "":
		offset := (pageNum - 1) * pageSize
		if offset >= out.Total {
			return out, nil
		}
		useLimit = pageSize
		pageQuery = `WITH ` + perAssetCoverageCTE + selectCols + `
FROM per_asset
WHERE state = $2
ORDER BY asset_label ASC, asset_id ASC
LIMIT $3 OFFSET $4`
		pageArgs = []any{taskID, stateFilter, pageSize + 1, offset}
	case perStateLimit > 0:
		pageQuery = `WITH ` + perAssetCoverageCTE + `,
ranked AS (
  SELECT *, row_number() OVER (PARTITION BY state ORDER BY asset_label ASC, asset_id ASC) AS rn
  FROM per_asset
)` + selectCols + `
FROM ranked
WHERE rn <= $2
ORDER BY ` + stateRankCaseSQL + ` ASC, asset_label ASC, asset_id ASC`
		pageArgs = []any{taskID, perStateLimit}
	default:
		offset := (pageNum - 1) * pageSize
		if offset >= out.Total {
			return out, nil
		}
		useLimit = pageSize
		pageQuery = `WITH ` + perAssetCoverageCTE + selectCols + `
FROM per_asset
ORDER BY ` + stateRankCaseSQL + ` ASC, asset_label ASC, asset_id ASC
LIMIT $2 OFFSET $3`
		pageArgs = []any{taskID, pageSize + 1, offset}
	}

	rows, err := tx.Query(pageQuery, pageArgs...)
	if err != nil {
		return nil, err
	}
	applicableByAsset := make(map[int64][]string)
	pageAssetIDs := make([]int64, 0, pageSize)
	loadedPerState := make(map[string]int, len(AssetCoverageStateOrder))
	for rows.Next() {
		var rec AssetCoverageSummary
		var domainsJSON string
		if err := rows.Scan(
			&rec.AssetID, &rec.AssetType, &rec.AssetLabel, &rec.State,
			&rec.TotalApplicable, &rec.Denominator, &rec.CoveredCount, &rec.PartialCount,
			&rec.BlockedCount, &rec.RetryBlockedCount, &rec.UntestedCount,
			&rec.ApprovedNACount, &rec.PendingNACount, &rec.InFlightCount,
			&rec.ClaimedDomainCount, &rec.ClaimRecordCount, &rec.IntentCount,
			&rec.EvidenceCount, &rec.FindingDomainCount,
			&domainsJSON,
		); err != nil {
			rows.Close()
			return nil, err
		}
		if useLimit > 0 && len(out.Assets) >= useLimit {
			out.HasMore = true
			break
		}
		var doms []string
		if err := json.Unmarshal([]byte(domainsJSON), &doms); err != nil {
			rows.Close()
			return nil, fmt.Errorf("parse applicable domains for asset %d: %w", rec.AssetID, err)
		}
		applicableByAsset[rec.AssetID] = doms
		pageAssetIDs = append(pageAssetIDs, rec.AssetID)
		loadedPerState[rec.State]++
		out.Assets = append(out.Assets, rec)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if stateFilter == "" && perStateLimit > 0 {
		out.StateHasMore = make(map[string]bool, len(AssetCoverageStateOrder))
		for _, st := range out.StateTotals {
			more := st.AssetCount > loadedPerState[st.State]
			out.StateHasMore[st.State] = more
			if more {
				out.HasMore = true
			}
		}
	}

	if len(pageAssetIDs) > 0 {
		if err := loadPageDomainChipsTx(tx, taskID, pageAssetIDs, applicableByAsset, out.Assets); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type domainChipOverlay struct {
	baseStatus string
	pendingNA  bool
	retryable  bool
	inFlight   bool
}

func loadPageDomainChipsTx(
	tx *sql.Tx,
	taskID int64,
	assetIDs []int64,
	applicableByAsset map[int64][]string,
	summaries []AssetCoverageSummary,
) error {
	idsJSON, err := json.Marshal(assetIDs)
	if err != nil {
		return err
	}
	overlays := make(map[int64]map[string]*domainChipOverlay, len(assetIDs))
	getOverlay := func(assetID int64, dom string) *domainChipOverlay {
		m := overlays[assetID]
		if m == nil {
			m = make(map[string]*domainChipOverlay)
			overlays[assetID] = m
		}
		ov := m[dom]
		if ov == nil {
			ov = &domainChipOverlay{baseStatus: CoverageStatusUntested}
			m[dom] = ov
		}
		return ov
	}

	claimRows, err := tx.Query(`WITH `+domainCoverageScopeCTE+`,
page_ids AS (
  SELECT value::bigint AS id FROM jsonb_array_elements_text($2::jsonb)
),
winning AS (
  SELECT DISTINCT ON (c.asset_id, c.domain)
         c.asset_id, c.domain, c.task_id, c.status, c.approved_by, c.approved_at,
         (c.blocked_until IS NOT NULL AND c.blocked_until <= now()) AS retryable
  FROM coverage_claims c
  JOIN context_tasks ctx ON ctx.task_id = c.task_id
  JOIN page_ids p ON p.id = c.asset_id
  WHERE (c.task_id = $1 OR c.status = 'covered')
  ORDER BY c.asset_id, c.domain,
    CASE
      WHEN c.status = 'covered' THEN 1
      WHEN c.task_id = $1 AND c.status = 'not_applicable' AND c.approved_by IS NOT NULL AND btrim(c.approved_by) <> '' AND c.approved_at IS NOT NULL THEN 2
      WHEN c.task_id = $1 AND c.status = 'partial' THEN 3
      WHEN c.task_id = $1 AND c.status = 'blocked' THEN 4
      WHEN c.task_id = $1 AND c.status = 'not_applicable' THEN 5
      ELSE 6
    END ASC,
    (c.task_id = $1) DESC,
    c.updated_at DESC,
    c.id DESC
)
SELECT asset_id, domain, task_id, status, COALESCE(approved_by,''), approved_at, retryable
FROM winning`, taskID, string(idsJSON))
	if err != nil {
		return err
	}
	for claimRows.Next() {
		var (
			assetID    int64
			dom        string
			cTaskID    int64
			status     string
			approvedBy string
			approvedAt sql.NullTime
			retryable  bool
		)
		if err := claimRows.Scan(&assetID, &dom, &cTaskID, &status, &approvedBy, &approvedAt, &retryable); err != nil {
			claimRows.Close()
			return err
		}
		ov := getOverlay(assetID, dom)
		switch {
		case status == CoverageStatusCovered:
			ov.baseStatus = CoverageStatusCovered
		case cTaskID == taskID && status == CoverageStatusNotApplicable && strings.TrimSpace(approvedBy) != "" && approvedAt.Valid:
			ov.baseStatus = CoverageStatusNotApplicable
		case cTaskID == taskID && status == CoverageStatusPartial:
			ov.baseStatus = CoverageStatusPartial
		case cTaskID == taskID && status == CoverageStatusBlocked:
			ov.retryable = retryable
			if retryable {
				ov.baseStatus = "retry_blocked"
			} else {
				ov.baseStatus = CoverageStatusBlocked
			}
		case cTaskID == taskID && status == CoverageStatusNotApplicable:
			ov.baseStatus = CoverageStatusUntested
			ov.pendingNA = true
		}
	}
	if err := claimRows.Err(); err != nil {
		claimRows.Close()
		return err
	}
	claimRows.Close()

	resRows, err := tx.Query(`WITH page_ids AS (
  SELECT value::bigint AS id FROM jsonb_array_elements_text($2::jsonb)
)
SELECT DISTINCT r.asset_id, r.domain
FROM coverage_reservations r
JOIN exploration_nodes n ON n.id = r.intent_id AND n.kind = 'intent' AND n.state IN ('open','running','paused')
JOIN page_ids p ON p.id = r.asset_id
WHERE r.task_id = $1 AND r.expires_at > now()`, taskID, string(idsJSON))
	if err != nil {
		return err
	}
	for resRows.Next() {
		var assetID int64
		var dom string
		if err := resRows.Scan(&assetID, &dom); err != nil {
			resRows.Close()
			return err
		}
		ov := getOverlay(assetID, dom)
		if ov.baseStatus != CoverageStatusCovered && ov.baseStatus != CoverageStatusNotApplicable {
			ov.inFlight = true
		}
	}
	if err := resRows.Err(); err != nil {
		resRows.Close()
		return err
	}
	resRows.Close()

	for i := range summaries {
		doms := applicableByAsset[summaries[i].AssetID]
		chips := make([]AssetCoverageDomainChip, 0, len(doms))
		byDom := overlays[summaries[i].AssetID]
		for _, dom := range doms {
			ov := byDom[dom]
			base := CoverageStatusUntested
			inFlight := false
			pendingNA := false
			retryable := false
			if ov != nil {
				base = ov.baseStatus
				inFlight = ov.inFlight
				pendingNA = ov.pendingNA
				retryable = ov.retryable
			}
			eff := computeEffectiveDomainStatus(base, inFlight, pendingNA)
			chips = append(chips, AssetCoverageDomainChip{
				Domain:          dom,
				Label:           coverageDomainLabel(dom),
				BaseStatus:      base,
				EffectiveStatus: eff,
				InFlight:        inFlight,
				PendingNA:       pendingNA,
				Retryable:       retryable,
			})
		}
		sort.Slice(chips, func(a, b int) bool {
			ra, rb := domainEffectiveStatusRank(chips[a].EffectiveStatus), domainEffectiveStatusRank(chips[b].EffectiveStatus)
			if ra != rb {
				return ra < rb
			}
			ca, cb := coverageDomainSortOrder(chips[a].Domain), coverageDomainSortOrder(chips[b].Domain)
			if ca != cb {
				return ca < cb
			}
			return chips[a].Domain < chips[b].Domain
		})
		summaries[i].Domains = chips
	}
	return nil
}

func computeEffectiveDomainStatus(baseStatus string, inFlight, pendingNA bool) string {
	switch {
	case baseStatus == CoverageStatusCovered:
		return CoverageStatusCovered
	case baseStatus == CoverageStatusNotApplicable:
		return CoverageStatusNotApplicable
	case inFlight:
		return "in_flight"
	case baseStatus == "retry_blocked":
		return "retry_blocked"
	case baseStatus == CoverageStatusBlocked:
		return CoverageStatusBlocked
	case baseStatus == CoverageStatusPartial:
		return CoverageStatusPartial
	case pendingNA:
		return "pending_na"
	default:
		return CoverageStatusUntested
	}
}

type assetDomainReservation struct {
	IntentID      int64
	IntentSummary string
	IntentState   string
}

// GetAssetCoverageDetail returns the authoritative per-domain breakdown for a single asset
// within a task's declared domain-coverage scope.
func (s *AssetStore) GetAssetCoverageDetail(taskID, assetID int64) (*AssetCoverageDetail, error) {
	if assetID <= 0 {
		return nil, locale.Errorf("%w: invalid asset_id", ErrCoverageInvalidFilter)
	}
	out := &AssetCoverageDetail{
		Enabled: true,
		InScope: false,
		AssetID: assetID,
		Domains: []AssetCoverageDomainDetail{},
	}
	if s == nil || s.db == nil || taskID <= 0 {
		return out, nil
	}

	tx, err := s.db.BeginTx(context.Background(), &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		assetType   string
		assetLabel  string
		domainsJSON string
		dbNow       time.Time
	)
	err = tx.QueryRow(`WITH `+domainCoverageTargetIDsCTE+`
SELECT a.type,
       COALESCE(NULLIF(a.url,''), NULLIF(a.domain,''), NULLIF(a.ip,''), NULLIF(a.app_name,''), NULLIF(a.root_domain,''), '') AS asset_label,
       COALESCE(array_to_json(coverage_applicable_domains(
         a.type, a.service_type, a.service_name, a.url, a.method,
         a.port, a.category, a.technologies, a.auth, a.params, a.extra
       ))::text, '[]'),
       now()
FROM domain_target_ids t
JOIN assets a ON a.id = t.id
WHERE t.id = $2`, taskID, assetID).Scan(&assetType, &assetLabel, &domainsJSON, &dbNow)
	if err == sql.ErrNoRows {
		return out, nil
	}
	if err != nil {
		return nil, err
	}

	var applicableDomains []string
	if err := json.Unmarshal([]byte(domainsJSON), &applicableDomains); err != nil {
		return nil, fmt.Errorf("parse applicable domains: %w", err)
	}
	applicableSet := make(map[string]bool, len(applicableDomains))
	for _, d := range applicableDomains {
		applicableSet[d] = true
	}

	claimRows, err := tx.Query(`WITH `+domainCoverageScopeCTE+`
SELECT c.id, c.task_id, c.asset_id, a.type,
       COALESCE(NULLIF(a.url,''), NULLIF(a.domain,''), NULLIF(a.ip,''), NULLIF(a.app_name,''), NULLIF(a.root_domain,''), '') AS asset_label,
       c.domain, c.status, COALESCE(c.outcome, ''),
       c.evidence_node_id,
       COALESCE(ev.kind, ''),
       COALESCE(ev.payload->>'summary', ''),
       COALESCE(CASE WHEN jsonb_typeof(ev.payload->'evidence') = 'object' THEN ev.payload->'evidence'->>'poc' ELSE ev.payload->>'evidence' END, ''),
       COALESCE(ev.payload->>'confidence', ''),
       c.intent_id,
       COALESCE(it.payload->>'summary', ''),
       COALESCE(c.method, ''),
       COALESCE(c.reason, ''),
       COALESCE(c.approved_by, ''),
       c.approved_at,
       c.attempt_count,
       c.last_attempt_at,
       c.blocked_until,
       c.source,
       COALESCE(c.created_by, ''),
       COALESCE(c.evidence_history, '[]'::jsonb),
       c.created_at,
       c.updated_at
FROM coverage_claims c
JOIN context_tasks ctx ON ctx.task_id = c.task_id
JOIN assets a ON a.id = c.asset_id
LEFT JOIN exploration_nodes ev ON ev.id = c.evidence_node_id
LEFT JOIN exploration_nodes it ON it.id = c.intent_id
WHERE c.asset_id = $2
  AND (c.task_id = $1 OR c.status = 'covered')
ORDER BY (c.task_id = $1) DESC, c.updated_at DESC, c.id DESC`, taskID, assetID)
	if err != nil {
		return nil, err
	}
	claimsByDom := make(map[string][]CoverageClaimRecord)
	totalClaimRecords := 0
	intentSet := make(map[int64]bool)
	evidenceSet := make(map[int64]bool)
	for claimRows.Next() {
		var rec CoverageClaimRecord
		var evID, intentID sql.NullInt64
		var approvedAt, lastAttemptAt, blockedUntil sql.NullTime
		var historyRaw []byte
		if err := claimRows.Scan(
			&rec.ID, &rec.TaskID, &rec.AssetID, &rec.AssetType, &rec.AssetLabel,
			&rec.Domain, &rec.Status, &rec.Outcome,
			&evID, &rec.EvidenceKind, &rec.EvidenceSummary, &rec.EvidenceText, &rec.EvidenceConfidence,
			&intentID, &rec.IntentSummary,
			&rec.Method, &rec.Reason, &rec.ApprovedBy, &approvedAt,
			&rec.AttemptCount, &lastAttemptAt, &blockedUntil,
			&rec.Source, &rec.CreatedBy, &historyRaw, &rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			claimRows.Close()
			return nil, err
		}
		if !applicableSet[rec.Domain] {
			continue
		}
		if rec.TaskID != taskID {
			rec.Inherited = true
			src := rec.TaskID
			rec.SourceTaskID = &src
		}
		if evID.Valid {
			v := evID.Int64
			rec.EvidenceNodeID = &v
			if v > 0 {
				evidenceSet[v] = true
			}
		}
		if intentID.Valid {
			v := intentID.Int64
			rec.IntentID = &v
			if v > 0 {
				intentSet[v] = true
			}
		}
		if approvedAt.Valid {
			v := approvedAt.Time
			rec.ApprovedAt = &v
		}
		if lastAttemptAt.Valid {
			v := lastAttemptAt.Time
			rec.LastAttemptAt = &v
		}
		if blockedUntil.Valid {
			v := blockedUntil.Time
			rec.BlockedUntil = &v
			rec.RetryAfter = &v
		}
		if rec.Status == CoverageStatusNotApplicable {
			if strings.TrimSpace(rec.ApprovedBy) != "" && rec.ApprovedAt != nil {
				rec.ApprovalState = CoverageApprovalApproved
			} else {
				rec.ApprovalState = CoverageApprovalPending
			}
		} else {
			rec.ApprovalState = CoverageApprovalNotRequired
		}
		if len(historyRaw) > 0 {
			_ = json.Unmarshal(historyRaw, &rec.EvidenceHistory)
		}
		claimsByDom[rec.Domain] = append(claimsByDom[rec.Domain], rec)
		totalClaimRecords++
	}
	if err := claimRows.Err(); err != nil {
		claimRows.Close()
		return nil, err
	}
	claimRows.Close()

	resRows, err := tx.Query(`SELECT r.domain, r.intent_id, COALESCE(n.payload->>'summary', ''), n.state
FROM coverage_reservations r
JOIN exploration_nodes n ON n.id = r.intent_id AND n.kind = 'intent' AND n.state IN ('open','running','paused')
WHERE r.task_id = $1 AND r.asset_id = $2 AND r.expires_at > now()
ORDER BY r.domain ASC, r.intent_id ASC`, taskID, assetID)
	if err != nil {
		return nil, err
	}
	resByDom := make(map[string]assetDomainReservation)
	for resRows.Next() {
		var dom string
		var r assetDomainReservation
		if err := resRows.Scan(&dom, &r.IntentID, &r.IntentSummary, &r.IntentState); err != nil {
			resRows.Close()
			return nil, err
		}
		if !applicableSet[dom] {
			continue
		}
		if _, exists := resByDom[dom]; !exists {
			resByDom[dom] = r
		}
	}
	if err := resRows.Err(); err != nil {
		resRows.Close()
		return nil, err
	}
	resRows.Close()

	summary := &AssetCoverageSummary{
		AssetID:          assetID,
		AssetType:        assetType,
		AssetLabel:       assetLabel,
		TotalApplicable:  len(applicableDomains),
		ClaimRecordCount: totalClaimRecords,
		EvidenceCount:    len(evidenceSet),
	}
	details := make([]AssetCoverageDomainDetail, 0, len(applicableDomains))
	chips := make([]AssetCoverageDomainChip, 0, len(applicableDomains))

	for _, dom := range applicableDomains {
		list := claimsByDom[dom]
		var (
			coveredClaim   *CoverageClaimRecord
			localAppNA     *CoverageClaimRecord
			localPartial   *CoverageClaimRecord
			localBlocked   *CoverageClaimRecord
			localPendingNA *CoverageClaimRecord
		)
		for i := range list {
			c := &list[i]
			switch {
			case c.Status == CoverageStatusCovered && coveredClaim == nil:
				coveredClaim = c
			case !c.Inherited && c.Status == CoverageStatusNotApplicable && c.ApprovalState == CoverageApprovalApproved && localAppNA == nil:
				localAppNA = c
			case !c.Inherited && c.Status == CoverageStatusPartial && localPartial == nil:
				localPartial = c
			case !c.Inherited && c.Status == CoverageStatusBlocked && localBlocked == nil:
				localBlocked = c
			case !c.Inherited && c.Status == CoverageStatusNotApplicable && c.ApprovalState == CoverageApprovalPending && localPendingNA == nil:
				localPendingNA = c
			}
		}

		var (
			winning    *CoverageClaimRecord
			baseStatus = CoverageStatusUntested
			pendingNA  bool
			retryable  bool
		)
		switch {
		case coveredClaim != nil:
			winning = coveredClaim
			baseStatus = CoverageStatusCovered
			summary.CoveredCount++
		case localAppNA != nil:
			winning = localAppNA
			baseStatus = CoverageStatusNotApplicable
			summary.ApprovedNACount++
		case localPartial != nil:
			winning = localPartial
			baseStatus = CoverageStatusPartial
			summary.PartialCount++
		case localBlocked != nil:
			winning = localBlocked
			retryable = localBlocked.BlockedUntil != nil && !localBlocked.BlockedUntil.After(dbNow)
			if retryable {
				baseStatus = "retry_blocked"
				summary.RetryBlockedCount++
			} else {
				baseStatus = CoverageStatusBlocked
			}
			summary.BlockedCount++
		default:
			winning = localPendingNA
			pendingNA = localPendingNA != nil
			baseStatus = CoverageStatusUntested
			summary.UntestedCount++
			if pendingNA {
				summary.PendingNACount++
			}
		}

		if winning != nil {
			summary.ClaimedDomainCount++
			if winning.Outcome == CoverageOutcomeFinding || strings.EqualFold(winning.EvidenceKind, "finding") {
				summary.FindingDomainCount++
			}
		}

		res, hasRes := resByDom[dom]
		inFlight := hasRes && baseStatus != CoverageStatusCovered && baseStatus != CoverageStatusNotApplicable
		if inFlight {
			summary.InFlightCount++
			if res.IntentID > 0 {
				intentSet[res.IntentID] = true
			}
		}

		eff := computeEffectiveDomainStatus(baseStatus, inFlight, pendingNA)
		det := AssetCoverageDomainDetail{
			Domain:          dom,
			Label:           coverageDomainLabel(dom),
			BaseStatus:      baseStatus,
			EffectiveStatus: eff,
			InFlight:        inFlight,
			PendingNA:       pendingNA,
			Retryable:       retryable,
			Claim:           winning,
			AllClaims:       list,
		}
		if winning != nil {
			det.BlockedUntil = winning.BlockedUntil
			det.RetryAfter = winning.RetryAfter
			det.Reason = winning.Reason
		}
		if inFlight {
			id := res.IntentID
			det.ReservedIntentID = &id
			det.ReservedIntentSummary = res.IntentSummary
			det.ReservedIntentState = res.IntentState
		}
		details = append(details, det)
		chips = append(chips, AssetCoverageDomainChip{
			Domain:          dom,
			Label:           det.Label,
			BaseStatus:      baseStatus,
			EffectiveStatus: eff,
			InFlight:        inFlight,
			PendingNA:       pendingNA,
			Retryable:       retryable,
		})
	}

	sort.Slice(details, func(a, b int) bool {
		ra, rb := domainEffectiveStatusRank(details[a].EffectiveStatus), domainEffectiveStatusRank(details[b].EffectiveStatus)
		if ra != rb {
			return ra < rb
		}
		ca, cb := coverageDomainSortOrder(details[a].Domain), coverageDomainSortOrder(details[b].Domain)
		if ca != cb {
			return ca < cb
		}
		return details[a].Domain < details[b].Domain
	})
	sort.Slice(chips, func(a, b int) bool {
		ra, rb := domainEffectiveStatusRank(chips[a].EffectiveStatus), domainEffectiveStatusRank(chips[b].EffectiveStatus)
		if ra != rb {
			return ra < rb
		}
		ca, cb := coverageDomainSortOrder(chips[a].Domain), coverageDomainSortOrder(chips[b].Domain)
		if ca != cb {
			return ca < cb
		}
		return chips[a].Domain < chips[b].Domain
	})

	summary.Denominator = summary.TotalApplicable - summary.ApprovedNACount
	if summary.Denominator < 0 {
		summary.Denominator = 0
	}
	summary.IntentCount = len(intentSet)
	summary.State = deriveAssetCoverageState(
		summary.TotalApplicable,
		summary.Denominator,
		summary.CoveredCount,
		summary.PartialCount,
		summary.BlockedCount,
		summary.ApprovedNACount,
		summary.InFlightCount,
	)
	summary.Domains = chips

	out.InScope = true
	out.Summary = summary
	out.Domains = details
	return out, nil
}
