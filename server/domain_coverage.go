package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/sebastianmkk/artifex/agent"
	"github.com/sebastianmkk/artifex/db"
	"github.com/sebastianmkk/artifex/locale"
)

func (s *Server) seedBuiltinToolByKey(key string) bool {
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != key {
			continue
		}
		schema, _ := json.Marshal(seed.Schema)
		agents, _ := json.Marshal(seed.Agents)
		if err := s.m.pg.SeedTool(seed.Key, seed.Desc, schema, agents); err != nil {
			log.Printf(locale.Text(locale.ServerDefault(), "[coverage] seed %s: %v"), key, err)
			return false
		}
		return true
	}
	return false
}

// seedDomainCoverageTools upgrades already-seeded databases once with the domain-coverage
// schema fields on record_fact, add_intent, and spawn_task while preserving custom prompts,
// descriptions, agent bindings, and enabled flags.
func (s *Server) seedDomainCoverageTools() {
	const flagV1 = "domain_coverage_tools_v1"
	const flagV2 = "domain_coverage_tools_v2"
	const flagV3 = "domain_coverage_tools_v3"
	const spawnDomainDesc = "Optional: enable domain-level (asset x domain) coverage tracking for the child task. Default true; set false to disable."
	const spawnDomainLegacyDesc = "Optional: enable domain-level (asset x domain) coverage tracking for the child task. Default false."
	if value, _, _ := s.m.pg.GetSetting(flagV1); value != "true" {
		if !s.seedBuiltinToolByKey("list_coverage_gaps") {
			return
		}

		// Merge coverage properties into record_fact and add_intent without overwriting edits.
		factCov := agent.FactCoverageSchema(locale.En)
		intentCov := agent.IntentCoverageSchema(locale.En)
		for _, spec := range []struct {
			key       string
			arrayProp string
			covSchema map[string]any
		}{
			{key: "record_fact", arrayProp: "facts", covSchema: factCov},
			{key: "add_intent", arrayProp: "intents", covSchema: intentCov},
		} {
			row, err := s.m.pg.GetTool(spec.key)
			if err != nil {
				log.Printf(locale.Text(locale.ServerDefault(), "[coverage] load %s: %v"), spec.key, err)
				return
			}
			if row == nil || !row.System {
				continue
			}
			var schema map[string]any
			if err := json.Unmarshal(row.Schema, &schema); err != nil || schema == nil {
				log.Printf(locale.Text(locale.ServerDefault(), "[coverage] invalid schema for %s: %v"), spec.key, err)
				return
			}
			props := objectProperty(schema, "properties")
			changed := false
			if _, exists := props["coverage"]; !exists {
				props["coverage"] = spec.covSchema
				changed = true
			}
			if arr, ok := props[spec.arrayProp].(map[string]any); ok {
				items := objectProperty(arr, "items")
				if _, ok := items["type"]; !ok {
					items["type"] = "object"
				}
				itemProps := objectProperty(items, "properties")
				if _, exists := itemProps["coverage"]; !exists {
					itemProps["coverage"] = spec.covSchema
					changed = true
				}
			}
			if !changed {
				continue
			}
			raw, _ := json.Marshal(schema)
			res, err := s.m.pg.Exec(`UPDATE tools SET schema=$2::jsonb,updated_at=now() WHERE key=$1 AND system AND schema=$3::jsonb`, spec.key, string(raw), string(row.Schema))
			if err != nil {
				log.Printf(locale.Text(locale.ServerDefault(), "[coverage] upgrade %s: %v"), spec.key, err)
				return
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return
			}
		}

		// Merge optional coverage_enabled and domain_coverage_enabled parameters into spawn_task.
		if row, err := s.m.pg.GetTool("spawn_task"); err == nil && row != nil && row.System {
			var schema map[string]any
			if json.Unmarshal(row.Schema, &schema) == nil && schema != nil {
				props := objectProperty(schema, "properties")
				changed := false
				if _, exists := props["coverage_enabled"]; !exists {
					props["coverage_enabled"] = map[string]any{
						"type":        "boolean",
						"description": "Optional: enable asset coverage tracking (default true).",
					}
					changed = true
				}
				if _, exists := props["domain_coverage_enabled"]; !exists {
					props["domain_coverage_enabled"] = map[string]any{
						"type":        "boolean",
						"description": spawnDomainDesc,
					}
					changed = true
				}
				if changed {
					raw, _ := json.Marshal(schema)
					_, _ = s.m.pg.Exec(`UPDATE tools SET schema=$2::jsonb,updated_at=now() WHERE key='spawn_task' AND system AND schema=$3::jsonb`, string(raw), string(row.Schema))
				}
			}
		}

		_ = s.m.pg.SetSetting(flagV1, "true")
	}

	if value, _, _ := s.m.pg.GetSetting(flagV2); value != "true" {
		if !s.seedBuiltinToolByKey("approve_coverage_claim") {
			return
		}
		_ = s.m.pg.SetSetting(flagV2, "true")
	}

	if value, _, _ := s.m.pg.GetSetting(flagV3); value != "true" {
		if row, err := s.m.pg.GetTool("spawn_task"); err == nil && row != nil && row.System {
			var schema map[string]any
			if json.Unmarshal(row.Schema, &schema) == nil && schema != nil {
				prop, _ := objectProperty(schema, "properties")["domain_coverage_enabled"].(map[string]any)
				if desc, _ := prop["description"].(string); desc == spawnDomainLegacyDesc {
					prop["description"] = spawnDomainDesc
					raw, _ := json.Marshal(schema)
					_, _ = s.m.pg.Exec(`UPDATE tools SET schema=$1::jsonb,updated_at=now() WHERE key='spawn_task' AND system AND schema=$2::jsonb`, string(raw), string(row.Schema))
				}
			}
		}
		_ = s.m.pg.SetSetting(flagV3, "true")
	}
}

func parseCoveragePagination(r *http.Request) (int, int, error) {
	page := 1
	pageSize := db.DefaultAPICoveragePageSize
	if raw := strings.TrimSpace(r.URL.Query().Get("page")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 || v > db.MaxAPICoveragePage {
			return 0, 0, locale.Errorf("%w: page must be between 1 and %d", db.ErrCoverageInvalidFilter, db.MaxAPICoveragePage)
		}
		page = v
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("page_size")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			return 0, 0, locale.Errorf("%w: page_size must be a positive integer", db.ErrCoverageInvalidFilter)
		}
		if v > db.MaxAPICoveragePageSize {
			v = db.MaxAPICoveragePageSize
		}
		pageSize = v
	}
	return page, pageSize, nil
}

// taskCoverageGaps returns paginated/keyset domain coverage gaps for a task.
func (s *Server) taskCoverageGaps(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, locale.Text(responseLanguage(w), "Asset store is unavailable"))
		return
	}
	pageNum, pageSize, err := parseCoveragePagination(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain != "" && !db.ValidCoverageDomain(domain) {
		writeErr(w, http.StatusBadRequest, "invalid domain filter")
		return
	}
	assetType := strings.TrimSpace(r.URL.Query().Get("type"))
	if assetType != "" && !db.ValidCoverageAssetType(assetType) {
		writeErr(w, http.StatusBadRequest, "invalid asset type filter")
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" {
		switch status {
		case db.CoverageStatusUntested, db.CoverageStatusPartial, db.CoverageStatusBlocked, "retry_blocked", "all_open":
		default:
			writeErr(w, http.StatusBadRequest, "invalid status filter")
			return
		}
	}
	unreservedOnly := false
	if raw := strings.TrimSpace(r.URL.Query().Get("unreserved_only")); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid unreserved_only filter")
			return
		}
		unreservedOnly = v
	}
	cursor := strings.TrimSpace(r.URL.Query().Get("cursor"))

	// Disabled mode returns immediately without evaluating any domain cross-product.
	if !t.EffectiveDomainCoverage() {
		writeJSON(w, http.StatusOK, &db.CoverageGapPage{
			Enabled:  false,
			Gaps:     []db.CoverageGap{},
			Total:    0,
			Page:     pageNum,
			PageSize: pageSize,
			HasMore:  false,
		})
		return
	}

	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	res, err := as.ListCoverageGapsUI(taskID, db.CoverageGapFilter{
		Domain:         domain,
		AssetType:      assetType,
		Status:         status,
		UnreservedOnly: unreservedOnly,
		Page:           pageNum,
		PageSize:       pageSize,
		Cursor:         cursor,
	})
	if err != nil {
		if errors.Is(err, db.ErrCoverageInvalidFilter) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// taskCoverageClaims returns the read-only claim list with evidence, provenance, and approval state.
func (s *Server) taskCoverageClaims(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, locale.Text(responseLanguage(w), "Asset store is unavailable"))
		return
	}
	pageNum, pageSize, err := parseCoveragePagination(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain != "" && !db.ValidCoverageDomain(domain) {
		writeErr(w, http.StatusBadRequest, "invalid domain filter")
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if status != "" && !db.ValidCoverageStatus(status) {
		writeErr(w, http.StatusBadRequest, "invalid status filter")
		return
	}
	approvalState := strings.TrimSpace(r.URL.Query().Get("approval_state"))
	if approvalState != "" && approvalState != db.CoverageApprovalApproved && approvalState != db.CoverageApprovalPending && approvalState != db.CoverageApprovalNotRequired {
		writeErr(w, http.StatusBadRequest, "invalid approval_state filter")
		return
	}
	var assetID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("asset_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid asset_id filter")
			return
		}
		assetID = v
	}

	if !t.EffectiveDomainCoverage() {
		writeJSON(w, http.StatusOK, &db.CoverageClaimPage{
			Enabled:  false,
			Claims:   []db.CoverageClaimRecord{},
			Total:    0,
			Page:     pageNum,
			PageSize: pageSize,
			HasMore:  false,
		})
		return
	}

	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	res, err := as.ListCoverageClaims(taskID, db.CoverageClaimFilter{
		Domain:        domain,
		Status:        status,
		ApprovalState: approvalState,
		AssetID:       assetID,
		Page:          pageNum,
		PageSize:      pageSize,
	})
	if err != nil {
		if errors.Is(err, db.ErrCoverageInvalidFilter) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// taskCoverageAssets returns bounded per-asset coverage summaries plus exact server-computed
// state totals across all declared-scope assets.
func (s *Server) taskCoverageAssets(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, locale.Text(responseLanguage(w), "Asset store is unavailable"))
		return
	}
	pageNum, pageSize, err := parseCoveragePagination(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	if state != "" && !db.ValidAssetCoverageState(state) {
		writeErr(w, http.StatusBadRequest, "invalid state filter")
		return
	}
	perStateLimit := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("per_state_limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			writeErr(w, http.StatusBadRequest, "per_state_limit must be a positive integer")
			return
		}
		if v > db.MaxAPICoveragePerStateLimit {
			v = db.MaxAPICoveragePerStateLimit
		}
		perStateLimit = v
	}
	if state != "" && perStateLimit > 0 {
		writeErr(w, http.StatusBadRequest, "state and per_state_limit cannot be combined")
		return
	}

	if !t.EffectiveDomainCoverage() {
		writeJSON(w, http.StatusOK, db.EmptyAssetCoverageSummaryPage(pageNum, pageSize, perStateLimit))
		return
	}

	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	res, err := as.ListAssetCoverageSummaries(taskID, db.AssetCoverageSummaryFilter{
		State:         state,
		Page:          pageNum,
		PageSize:      pageSize,
		PerStateLimit: perStateLimit,
	})
	if err != nil {
		if errors.Is(err, db.ErrCoverageInvalidFilter) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// taskCoverageAssetDetail returns the authoritative per-domain breakdown for a single asset.
func (s *Server) taskCoverageAssetDetail(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, locale.Text(responseLanguage(w), "Asset store is unavailable"))
		return
	}
	assetID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("assetId")), 10, 64)
	if err != nil || assetID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid asset id")
		return
	}

	if !t.EffectiveDomainCoverage() {
		writeJSON(w, http.StatusOK, &db.AssetCoverageDetail{
			Enabled: false,
			InScope: false,
			AssetID: assetID,
			Domains: []db.AssetCoverageDomainDetail{},
		})
		return
	}

	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	res, err := as.GetAssetCoverageDetail(taskID, assetID)
	if err != nil {
		if errors.Is(err, db.ErrCoverageInvalidFilter) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) authenticatedCoverageApprover(r *http.Request) (string, bool) {
	if key := apiKeyPrincipal(r); key != nil {
		return fmt.Sprintf("%s (api_key:%d)", key.Owner, key.ID), true
	}
	owner, ok := jwtOwner(extractToken(r), s.jwtKey)
	if !ok {
		return "", false
	}
	return owner, true
}

// approveTaskCoverageClaim approves a pending not_applicable coverage claim for a task.
func (s *Server) approveTaskCoverageClaim(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.authenticatedCoverageApprover(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Unauthorized")
		return
	}
	t, found := s.m.Task(r.PathValue("id"))
	if !found {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, locale.Text(responseLanguage(w), "Asset store is unavailable"))
		return
	}
	claimID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("claimId")), 10, 64)
	if err != nil || claimID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid claim id")
		return
	}
	if !t.EffectiveDomainCoverage() {
		writeErr(w, http.StatusConflict, "domain coverage is disabled for this task")
		return
	}

	var req struct {
		Reason string `json:"reason"`
	}
	if r.Body == nil {
		writeErr(w, http.StatusBadRequest, "invalid approval request body")
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid approval request body")
		return
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid approval request body")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		writeErr(w, http.StatusBadRequest, "approval reason is required")
		return
	}
	if !db.IsValidCoverageRationale(reason) {
		writeErr(w, http.StatusBadRequest, "approval reason must be concrete and non-empty")
		return
	}

	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	rec, err := as.ApproveCoverageClaimRecord(db.ApproveCoverageClaimInput{
		TaskID:     taskID,
		ClaimID:    claimID,
		ApprovedBy: actor,
		ActorRole:  db.CoverageSourceHuman,
		Reason:     reason,
		Language:   responseLanguage(w),
	})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrCoverageDomainDisabled):
			writeError(w, http.StatusConflict, err)
		case errors.Is(err, db.ErrCoverageClaimNotFound):
			writeError(w, http.StatusNotFound, err)
		case errors.Is(err, db.ErrCoverageClaimAlreadyApproved), errors.Is(err, db.ErrCoverageClaimDowngrade):
			writeError(w, http.StatusConflict, err)
		case errors.Is(err, db.ErrCoverageScopeDenied):
			writeError(w, http.StatusForbidden, err)
		case errors.Is(err, db.ErrCoverageClaimInvalid):
			writeError(w, http.StatusBadRequest, err)
		default:
			writeError(w, http.StatusInternalServerError, err)
		}
		return
	}
	if !isTerminalStatus(t.lifecycleSnapshot().Status) {
		t.Notify()
	}
	writeJSON(w, http.StatusOK, rec)
}
