package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sebastianmkk/artifex/locale"
)

// Test-only fault injection hooks (always nil in production).
var (
	testFactCoverageFaultHook    func(stage string) error
	testFindingCoverageFaultHook func(stage string) error
)

type CoverageClaimInput struct {
	TaskID                int64
	AssetID               int64
	Domain                string
	Status                string
	Outcome               string
	EvidenceNodeID        *int64
	IntentID              *int64
	Method                string
	Reason                string
	Source                string
	CreatedBy             string
	ApprovedBy            string
	AttemptCount          int
	BlockedUntil          *time.Time
	EvidenceText          string
	Confidence            string
	Language              locale.Lang
	SkipEvidenceNodeCheck bool
}

type FactCoverageClaimInput struct {
	AssetID      int64
	Domain       string
	Status       string
	Outcome      string
	Method       string
	Reason       string
	AttemptCount int
	BlockedUntil *time.Time
}

type RecordFactWithCoverageInput struct {
	TaskID        int64
	ExplorationID int64
	IntentID      int64
	OwnerNodeID   int64
	Role          string // worker | planner | human
	Worker        string
	Language      locale.Lang
	Summary       string
	Detail        string
	Evidence      string
	Confidence    string
	AssetIDs      []int64
	Claims        []FactCoverageClaimInput
}

type CreateIntentWithCoverageInput struct {
	TaskID          int64
	ExplorationID   int64
	Summary         string
	Priority        int
	Origin          string
	Language        locale.Lang
	AssetIDs        []int64
	ParentIDs       []int64
	CoverageTargets []CoverageTarget
	ReservationTTL  time.Duration
}

type FindingCoverageSyncResult struct {
	Status  string `json:"status"`
	Note    string `json:"note,omitempty"`
	Domain  string `json:"domain,omitempty"`
	AssetID int64  `json:"asset_id,omitempty"`
}

var weakMethodPlaceholders = map[string]bool{
	"n/a": true, "na": true, "none": true, "null": true, "unknown": true,
	"tested": true, "checked": true, "done": true, "ok": true, "-": true,
}

func isValidCoverageMethod(method string) bool {
	m := strings.TrimSpace(method)
	if len([]rune(m)) < 5 {
		return false
	}
	return !weakMethodPlaceholders[strings.ToLower(m)]
}

func IsValidCoverageRationale(reason string) bool {
	return isValidCoverageMethod(reason)
}

func normalizeVulnClassKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	prevSep := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevSep = false
		case r == '_' || r == '-' || r == ' ' || r == '/' || r == '.':
			if !prevSep && b.Len() > 0 {
				b.WriteByte('_')
				prevSep = true
			}
		}
	}
	return strings.Trim(b.String(), "_")
}

// Exact normalized vulnclass -> canonical coverage domain map (v1).
// Unknown classes return ("", false) and are never guessed.
var vulnClassToDomainMap = func() map[string]string {
	byDomain := map[string][]string{
		"authentication": {
			"auth_bypass", "authentication_bypass", "broken_authentication", "weak_password",
			"default_credentials", "credential_stuffing", "session_fixation", "session_hijacking",
			"jwt_bypass", "jwt_none", "mfa_bypass", "oauth_bypass", "account_takeover", "password_reset",
		},
		"access_control": {
			"idor", "bola", "bfla", "broken_access_control", "access_control",
			"privilege_escalation", "privesc", "vertical_privilege_escalation",
			"horizontal_privilege_escalation", "unauthorized_access", "unauthenticated_access",
			"missing_authorization", "tenant_isolation", "csrf", "cors_misconfiguration", "cors",
		},
		"injection": {
			"sqli", "sql_injection", "cmdi", "command_injection", "os_command_injection",
			"rce", "code_injection", "ssti", "template_injection", "ldap_injection",
			"xpath_injection", "nosql_injection", "nosqli", "el_injection", "ognl_injection",
			"crlf_injection", "header_injection", "xxe", "xml_external_entity", "graphql_injection",
		},
		"xss": {
			"xss", "reflected_xss", "stored_xss", "dom_xss", "cross_site_scripting", "html_injection",
		},
		"ssrf": {
			"ssrf", "server_side_request_forgery", "blind_ssrf", "internal_ssrf",
		},
		"file_deserialization": {
			"file_upload", "arbitrary_file_upload", "unrestricted_file_upload", "path_traversal",
			"directory_traversal", "lfi", "local_file_inclusion", "rfi", "remote_file_inclusion",
			"arbitrary_file_read", "arbitrary_file_write", "zip_slip", "deserialization",
			"insecure_deserialization", "java_deserialization", "php_deserialization",
			"pickle_deserialization", "unsafe_deserialization",
		},
		"business_logic": {
			"business_logic", "race_condition", "toctou", "replay_attack", "workflow_bypass",
			"price_manipulation", "payment_bypass", "rate_limit_bypass", "mass_assignment", "parameter_tampering",
		},
		"exposure": {
			"info_disclosure", "information_disclosure", "sensitive_data_exposure", "secret_exposure",
			"credential_leak", "api_key_leak", "debug_exposure", "backup_file", "source_code_disclosure",
			"git_exposure", "env_exposure", "directory_listing", "verbose_error", "stack_trace",
			"security_headers", "misconfiguration", "exposed_metrics", "swagger_exposure", "actuator_exposure",
		},
		"service_surface": {
			"exposed_service", "open_port", "exposed_database", "exposed_redis", "exposed_docker",
			"exposed_admin_port", "anonymous_ftp", "anonymous_smb", "unauthenticated_service",
			"weak_tls", "ssl_tls",
		},
	}
	out := make(map[string]string, 128)
	for domain, classes := range byDomain {
		for _, c := range classes {
			out[c] = domain
		}
	}
	return out
}()

func MapVulnClassToDomain(vulnclass string) (string, bool) {
	dom, ok := vulnClassToDomainMap[normalizeVulnClassKey(vulnclass)]
	return dom, ok
}

func IsConfirmedFindingStatus(status string) bool {
	switch status {
	case FindingConfirmed, FindingResolved, FindingFixed, FindingRiskAccepted:
		return true
	}
	return false
}

// loadScopedAssetsTx loads the requested asset IDs strictly through the canonical
// domainCoverageTargetIDsCTE and checks interception rules inside the caller's transaction.
func loadScopedAssetsTx(tx *sql.Tx, lang locale.Lang, taskID int64, ids []int64) (map[int64]*Asset, error) {
	uniq := dedupePositiveIDs(ids)
	out := make(map[int64]*Asset, len(uniq))
	if len(uniq) == 0 {
		return out, nil
	}
	rows, err := tx.Query(`WITH `+domainCoverageTargetIDsCTE+`
SELECT a.id, a.type,
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), a.port, COALESCE(a.service_type,''), COALESCE(a.service_name,''),
       COALESCE(a.category,''), COALESCE(a.method,''),
       array_to_json(a.bound_domains)::text,
       array_to_json(a.technologies)::text,
       array_to_json(a.auth)::text,
       array_to_json(a.params)::text,
       COALESCE(a.extra,'{}'::jsonb)::text
FROM domain_target_ids t
JOIN assets a ON a.id = t.id
WHERE a.id = ANY($2::bigint[])`, taskID, uniq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		a := &Asset{}
		var port sql.NullInt64
		var boundJSON, techJSON, authJSON, paramsJSON, extraJSON string
		if err := rows.Scan(
			&a.ID, &a.Type, &a.Domain, &a.RootDomain, &a.IP, &a.URL, &port,
			&a.ServiceType, &a.ServiceName, &a.Category, &a.Method,
			&boundJSON, &techJSON, &authJSON, &paramsJSON, &extraJSON,
		); err != nil {
			return nil, err
		}
		if port.Valid {
			p := int(port.Int64)
			a.Port = &p
		}
		_ = json.Unmarshal([]byte(boundJSON), &a.BoundDomains)
		_ = json.Unmarshal([]byte(techJSON), &a.Technologies)
		_ = json.Unmarshal([]byte(authJSON), &a.Auth)
		_ = json.Unmarshal([]byte(paramsJSON), &a.Params)
		_ = json.Unmarshal([]byte(extraJSON), &a.Extra)
		out[a.ID] = a
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range uniq {
		if out[id] == nil {
			return nil, locale.Errorf("%w: asset %d is not in declared task scope", ErrCoverageScopeDenied, id)
		}
	}
	if hits, err := checkAssetsInterceptTx(tx, lang, taskID, out); err != nil {
		return nil, err
	} else if len(hits) > 0 {
		return nil, locale.Errorf("%w: %s", ErrCoverageScopeDenied, hits[0].DescribeForLanguage(lang))
	}
	return out, nil
}

func loadAssetsByIDsTx(tx *sql.Tx, ids []int64) (map[int64]*Asset, error) {
	uniq := dedupePositiveIDs(ids)
	out := make(map[int64]*Asset, len(uniq))
	if len(uniq) == 0 {
		return out, nil
	}
	rows, err := tx.Query(`
SELECT a.id, a.type,
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), a.port, COALESCE(a.service_type,''), COALESCE(a.service_name,''),
       COALESCE(a.category,''), COALESCE(a.method,''),
       array_to_json(a.bound_domains)::text,
       array_to_json(a.technologies)::text,
       array_to_json(a.auth)::text,
       array_to_json(a.params)::text,
       COALESCE(a.extra,'{}'::jsonb)::text
FROM assets a
WHERE a.id = ANY($1::bigint[])`, uniq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		a := &Asset{}
		var port sql.NullInt64
		var boundJSON, techJSON, authJSON, paramsJSON, extraJSON string
		if err := rows.Scan(
			&a.ID, &a.Type, &a.Domain, &a.RootDomain, &a.IP, &a.URL, &port,
			&a.ServiceType, &a.ServiceName, &a.Category, &a.Method,
			&boundJSON, &techJSON, &authJSON, &paramsJSON, &extraJSON,
		); err != nil {
			return nil, err
		}
		if port.Valid {
			p := int(port.Int64)
			a.Port = &p
		}
		_ = json.Unmarshal([]byte(boundJSON), &a.BoundDomains)
		_ = json.Unmarshal([]byte(techJSON), &a.Technologies)
		_ = json.Unmarshal([]byte(authJSON), &a.Auth)
		_ = json.Unmarshal([]byte(paramsJSON), &a.Params)
		_ = json.Unmarshal([]byte(extraJSON), &a.Extra)
		out[a.ID] = a
	}
	return out, rows.Err()
}

func checkAssetsInterceptTx(tx *sql.Tx, lang locale.Lang, taskID int64, assets map[int64]*Asset) ([]AssetInterceptHit, error) {
	if len(assets) == 0 {
		return nil, nil
	}
	blockRules := []AssetInterceptRule{}
	allowRules := []AssetInterceptRule{}

	grows, err := tx.Query(`SELECT id, enabled, kind, pattern, note, builtin, created_at, updated_at FROM asset_intercept_rules WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, err
	}
	for grows.Next() {
		var r AssetInterceptRule
		if err := grows.Scan(&r.ID, &r.Enabled, &r.Kind, &r.Pattern, &r.Note, &r.Builtin, &r.CreatedAt, &r.UpdatedAt); err != nil {
			grows.Close()
			return nil, err
		}
		blockRules = append(blockRules, r)
	}
	grows.Close()
	if err := grows.Err(); err != nil {
		return nil, err
	}

	if taskID > 0 {
		trows, err := tx.Query(`SELECT id, enabled, action, kind, pattern, note, created_at, updated_at FROM task_intercept_rules WHERE task_id=$1 AND enabled ORDER BY id`, taskID)
		if err != nil {
			return nil, err
		}
		for trows.Next() {
			var r AssetInterceptRule
			var action string
			if err := trows.Scan(&r.ID, &r.Enabled, &action, &r.Kind, &r.Pattern, &r.Note, &r.CreatedAt, &r.UpdatedAt); err != nil {
				trows.Close()
				return nil, err
			}
			if action == "allow" {
				allowRules = append(allowRules, r)
			} else {
				blockRules = append(blockRules, r)
			}
		}
		trows.Close()
		if err := trows.Err(); err != nil {
			return nil, err
		}
	}

	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	if lang == "" {
		lang = locale.ServerDefault()
	}
	var hits []AssetInterceptHit
	for _, a := range assets {
		domains, ips, urls := a.interceptCandidates()
		if d := EvaluateAssetGateForLanguage(lang, blockRules, allowRules, domains, ips, urls); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	return hits, nil
}

func dedupePositiveIDs(ids []int64) []int64 {
	seen := make(map[int64]bool, len(ids))
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

func verifyEvidenceNodeTx(tx *sql.Tx, taskID, nodeID, assetID int64) (string, string, string, error) {
	var kind, state, evidenceText, confidence string
	var anchored bool
	err := tx.QueryRow(`WITH `+domainCoverageScopeCTE+`
SELECT n.kind, n.state,
       COALESCE(CASE WHEN jsonb_typeof(n.payload->'evidence')='object' THEN n.payload->'evidence'->>'poc' ELSE n.payload->>'evidence' END, ''),
       COALESCE(n.payload->>'confidence', ''),
       EXISTS (SELECT 1 FROM exploration_anchors ea WHERE ea.node_id = n.id AND ea.asset_id = $3)
FROM exploration_nodes n
JOIN context_tasks ctx ON ctx.exploration_id = n.exploration_id
WHERE n.id = $2`, taskID, nodeID, assetID).Scan(&kind, &state, &evidenceText, &confidence, &anchored)
	if err == sql.ErrNoRows {
		return "", "", "", locale.Errorf("%w: evidence node %d does not belong to this task context", ErrCoverageClaimInvalid, nodeID)
	}
	if err != nil {
		return "", "", "", err
	}
	if kind != KindFact && kind != KindFinding {
		return "", "", "", locale.Errorf("%w: evidence node %d must be a fact or finding", ErrCoverageClaimInvalid, nodeID)
	}
	if state == "dismissed" {
		return "", "", "", locale.Errorf("%w: dismissed evidence node %d cannot support coverage", ErrCoverageClaimInvalid, nodeID)
	}
	if !anchored {
		return "", "", "", locale.Errorf("%w: evidence node %d is not anchored to asset %d", ErrCoverageClaimInvalid, nodeID, assetID)
	}
	return kind, evidenceText, confidence, nil
}

// UpsertCoverageClaim validates and upserts a single coverage claim atomically.
func (s *AssetStore) UpsertCoverageClaim(in CoverageClaimInput) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
		return 0, err
	}
	enabled, err := DomainCoverageEnabledTx(tx, in.TaskID)
	if err != nil {
		return 0, err
	}
	if !enabled {
		return 0, locale.Errorf("%w: domain coverage is disabled for task %d", ErrCoverageClaimInvalid, in.TaskID)
	}
	assets, err := loadScopedAssetsTx(tx, in.Language, in.TaskID, []int64{in.AssetID})
	if err != nil {
		return 0, err
	}
	id, err := upsertCoverageClaimTx(tx, assets[in.AssetID], in)
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func upsertCoverageClaimTx(tx *sql.Tx, asset *Asset, in CoverageClaimInput) (int64, error) {
	if asset == nil || in.TaskID <= 0 || in.AssetID <= 0 {
		return 0, locale.Errorf("%w: task_id and asset_id are required", ErrCoverageClaimInvalid)
	}
	if !ValidCoverageDomain(in.Domain) {
		return 0, locale.Errorf("%w: unknown domain %q", ErrCoverageClaimInvalid, in.Domain)
	}
	if !DomainApplicableToAsset(asset, in.Domain) {
		return 0, locale.Errorf("%w: domain %q is not applicable to asset %d (%s)", ErrCoverageClaimInvalid, in.Domain, asset.ID, asset.Type)
	}
	if !ValidCoverageStatus(in.Status) {
		return 0, locale.Errorf("%w: invalid status %q", ErrCoverageClaimInvalid, in.Status)
	}
	switch in.Source {
	case CoverageSourceWorker, CoverageSourcePlanner, CoverageSourceAutomatic, CoverageSourceHuman:
	default:
		return 0, locale.Errorf("%w: invalid source %q", ErrCoverageClaimInvalid, in.Source)
	}

	method := strings.TrimSpace(in.Method)
	reason := strings.TrimSpace(in.Reason)
	outcome := strings.TrimSpace(in.Outcome)
	evidenceText := strings.TrimSpace(in.EvidenceText)
	confidence := strings.ToLower(strings.TrimSpace(in.Confidence))
	var approvedBy *string
	var approvedAt *time.Time
	var blockedUntil *time.Time

	switch in.Status {
	case CoverageStatusCovered:
		if !ValidCoverageOutcome(outcome) {
			return 0, locale.Errorf("%w: covered claim requires outcome finding or no_issue", ErrCoverageClaimInvalid)
		}
		if in.EvidenceNodeID == nil || *in.EvidenceNodeID <= 0 {
			return 0, locale.Errorf("%w: covered claim requires evidence_node_id", ErrCoverageClaimInvalid)
		}
		if !isValidCoverageMethod(method) {
			return 0, locale.Errorf("%w: covered claim requires concrete method/probe", ErrCoverageClaimInvalid)
		}
		if !in.SkipEvidenceNodeCheck {
			_, nodeEv, nodeConf, err := verifyEvidenceNodeTx(tx, in.TaskID, *in.EvidenceNodeID, in.AssetID)
			if err != nil {
				return 0, err
			}
			if evidenceText == "" {
				evidenceText = strings.TrimSpace(nodeEv)
			}
			if confidence == "" {
				confidence = strings.ToLower(strings.TrimSpace(nodeConf))
			}
		}
		if evidenceText == "" {
			return 0, locale.Errorf("%w: covered claim requires non-empty evidence", ErrCoverageClaimInvalid)
		}
		if outcome == CoverageOutcomeNoIssue && confidence != "observed" {
			return 0, locale.Errorf("%w: covered/no_issue claim requires confidence=observed", ErrCoverageClaimInvalid)
		}
	case CoverageStatusPartial:
		if outcome != "" {
			return 0, locale.Errorf("%w: partial claim must not set outcome", ErrCoverageClaimInvalid)
		}
		if reason == "" {
			return 0, locale.Errorf("%w: partial claim requires progress reason", ErrCoverageClaimInvalid)
		}
	case CoverageStatusNotApplicable:
		if outcome != "" {
			return 0, locale.Errorf("%w: not_applicable claim must not set outcome", ErrCoverageClaimInvalid)
		}
		if reason == "" {
			return 0, locale.Errorf("%w: not_applicable claim requires reason", ErrCoverageClaimInvalid)
		}
		if in.EvidenceNodeID != nil && *in.EvidenceNodeID > 0 && !in.SkipEvidenceNodeCheck {
			_, nodeEv, _, err := verifyEvidenceNodeTx(tx, in.TaskID, *in.EvidenceNodeID, in.AssetID)
			if err != nil {
				return 0, err
			}
			if evidenceText == "" {
				evidenceText = strings.TrimSpace(nodeEv)
			}
		}
		if evidenceText == "" {
			return 0, locale.Errorf("%w: not_applicable claim requires evidence", ErrCoverageClaimInvalid)
		}
		// Workers can only propose N/A; only planner/human can approve.
		if in.Source == CoverageSourcePlanner || in.Source == CoverageSourceHuman {
			actor := strings.TrimSpace(in.ApprovedBy)
			if actor == "" {
				actor = strings.TrimSpace(in.CreatedBy)
			}
			if actor == "" {
				actor = in.Source
			}
			now := time.Now().UTC()
			approvedBy = &actor
			approvedAt = &now
		}
	case CoverageStatusBlocked:
		if outcome != "" {
			return 0, locale.Errorf("%w: blocked claim must not set outcome", ErrCoverageClaimInvalid)
		}
		if reason == "" {
			return 0, locale.Errorf("%w: blocked claim requires reason", ErrCoverageClaimInvalid)
		}
		if in.BlockedUntil == nil || in.BlockedUntil.IsZero() {
			return 0, locale.Errorf("%w: blocked claim requires blocked_until/retry_after", ErrCoverageClaimInvalid)
		}
		bt := in.BlockedUntil.UTC()
		blockedUntil = &bt
	}

	var outcomeArg, methodArg, reasonArg any
	if outcome != "" {
		outcomeArg = outcome
	}
	if method != "" {
		methodArg = method
	}
	if reason != "" {
		reasonArg = reason
	}

	// Lock existing claim for (task_id, asset_id, domain) if any.
	var (
		existingID       int64
		existingStatus   string
		existingOutcome  sql.NullString
		existingEvID     sql.NullInt64
		existingIntentID sql.NullInt64
		existingMethod   sql.NullString
		existingReason   sql.NullString
		existingApprBy   sql.NullString
		existingApprAt   sql.NullTime
		existingBlocked  sql.NullTime
		existingSource   string
		existingCreated  sql.NullString
		existingAttempts int
		existingHistory  []byte
		existingUpdated  time.Time
	)
	err := tx.QueryRow(`
SELECT id, status, outcome, evidence_node_id, intent_id, method, reason, approved_by, approved_at, blocked_until,
       source, created_by, attempt_count, evidence_history, updated_at
FROM coverage_claims
WHERE task_id=$1 AND asset_id=$2 AND domain=$3
FOR UPDATE`, in.TaskID, in.AssetID, in.Domain).Scan(
		&existingID, &existingStatus, &existingOutcome, &existingEvID, &existingIntentID,
		&existingMethod, &existingReason, &existingApprBy, &existingApprAt, &existingBlocked,
		&existingSource, &existingCreated, &existingAttempts, &existingHistory, &existingUpdated,
	)

	if err == sql.ErrNoRows {
		attempts := in.AttemptCount
		if attempts <= 0 {
			attempts = 1
		}
		now := time.Now().UTC()
		var id int64
		err = tx.QueryRow(`
INSERT INTO coverage_claims(
    task_id, asset_id, domain, status, outcome, evidence_node_id, intent_id,
    method, reason, approved_by, approved_at, attempt_count, last_attempt_at,
    blocked_until, source, created_by, evidence_history
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,NULLIF($16,''),'[]'::jsonb)
RETURNING id`,
			in.TaskID, in.AssetID, in.Domain, in.Status, outcomeArg, in.EvidenceNodeID, in.IntentID,
			methodArg, reasonArg, approvedBy, approvedAt, attempts, now,
			blockedUntil, in.Source, strings.TrimSpace(in.CreatedBy),
		).Scan(&id)
		return id, err
	}
	if err != nil {
		return 0, err
	}

	// Idempotent retry check.
	sameEv := (!existingEvID.Valid && in.EvidenceNodeID == nil) ||
		(existingEvID.Valid && in.EvidenceNodeID != nil && existingEvID.Int64 == *in.EvidenceNodeID)
	sameAppr := (existingApprBy.Valid && approvedBy != nil && existingApprBy.String == *approvedBy) ||
		(!existingApprBy.Valid && approvedBy == nil)
	sameBlocked := (!existingBlocked.Valid && blockedUntil == nil) ||
		(existingBlocked.Valid && blockedUntil != nil && existingBlocked.Time.Truncate(time.Second).Equal(blockedUntil.Truncate(time.Second)))
	if existingStatus == in.Status && existingOutcome.String == outcome && sameEv &&
		existingMethod.String == method && existingReason.String == reason && sameAppr && sameBlocked {
		return existingID, nil
	}

	existingApproved := existingStatus == CoverageStatusNotApplicable && existingApprBy.Valid && existingApprAt.Valid
	// Worker re-proposals after approval are versioned in history, never allowed to clobber the live approval.
	if existingApproved && in.Status == CoverageStatusNotApplicable && in.Source == CoverageSourceWorker {
		if sameEv && (existingReason.String == reason || strings.HasPrefix(existingReason.String, reason+" | Approved: ")) {
			return existingID, nil
		}
		var history []CoverageClaimHistoryEntry
		if len(existingHistory) > 0 {
			_ = json.Unmarshal(existingHistory, &history)
		}
		now := time.Now().UTC()
		history = append(history, CoverageClaimHistoryEntry{
			Action:         "reproposal_while_approved",
			Status:         in.Status,
			EvidenceNodeID: in.EvidenceNodeID,
			IntentID:       in.IntentID,
			Method:         method,
			Reason:         reason,
			ApprovalState:  CoverageApprovalPending,
			Source:         in.Source,
			CreatedBy:      strings.TrimSpace(in.CreatedBy),
			RecordedAt:     now,
		})
		histJSON, _ := json.Marshal(history)
		nextAttempts := existingAttempts + 1
		if in.AttemptCount > nextAttempts {
			nextAttempts = in.AttemptCount
		}
		_, err = tx.Exec(`
UPDATE coverage_claims SET
    attempt_count = $2,
    last_attempt_at = $3,
    evidence_history = $4::jsonb,
    updated_at = now()
WHERE id = $1`, existingID, nextAttempts, now, string(histJSON))
		return existingID, err
	}

	// Enforce non-downgrade of confirmed covered claims.
	if existingStatus == CoverageStatusCovered {
		if in.Status != CoverageStatusCovered {
			return 0, locale.Errorf("%w: cannot transition covered claim to %s", ErrCoverageClaimDowngrade, in.Status)
		}
		if existingOutcome.String == CoverageOutcomeFinding && outcome == CoverageOutcomeNoIssue {
			return 0, locale.Errorf("%w: cannot downgrade covered/finding to covered/no_issue", ErrCoverageClaimDowngrade)
		}
		if sameEv {
			return 0, locale.Errorf("%w: updating an existing covered claim requires newer evidence", ErrCoverageClaimInvalid)
		}
	}

	var history []CoverageClaimHistoryEntry
	if len(existingHistory) > 0 {
		_ = json.Unmarshal(existingHistory, &history)
	}
	now := time.Now().UTC()
	prevEntry := CoverageClaimHistoryEntry{
		Status:     existingStatus,
		Outcome:    existingOutcome.String,
		Method:     existingMethod.String,
		Reason:     existingReason.String,
		Source:     existingSource,
		CreatedBy:  existingCreated.String,
		RecordedAt: existingUpdated.UTC(),
	}
	switch {
	case existingApproved:
		prevEntry.ApprovalState = CoverageApprovalApproved
	case existingStatus == CoverageStatusNotApplicable:
		prevEntry.ApprovalState = CoverageApprovalPending
	default:
		prevEntry.ApprovalState = CoverageApprovalNotRequired
	}
	if existingEvID.Valid {
		v := existingEvID.Int64
		prevEntry.EvidenceNodeID = &v
	}
	if existingIntentID.Valid {
		v := existingIntentID.Int64
		prevEntry.IntentID = &v
	}
	if existingApproved {
		apprAtUTC := existingApprAt.Time.UTC()
		actor := ""
		if in.Source == CoverageSourcePlanner || in.Source == CoverageSourceHuman {
			actor = strings.TrimSpace(in.ApprovedBy)
		}
		if actor == "" {
			actor = strings.TrimSpace(in.CreatedBy)
		}
		if actor == "" {
			actor = in.Source
		}
		prevEntry.ApprovedBy = existingApprBy.String
		prevEntry.ApprovedAt = &apprAtUTC
		prevEntry.RevokedBy = actor
		prevEntry.RevokedAt = &now
		if in.Status == CoverageStatusNotApplicable {
			prevEntry.Action = "approval_superseded"
		} else {
			prevEntry.Action = "approval_revoked"
		}
		revokeReason := reason
		if revokeReason == "" {
			revokeReason = method
		}
		if revokeReason == "" {
			revokeReason = "superseded by " + in.Status + " claim"
		}
		prevEntry.RevokeReason = revokeReason
	}
	history = append(history, prevEntry)
	histJSON, _ := json.Marshal(history)

	nextAttempts := existingAttempts + 1
	if in.AttemptCount > nextAttempts {
		nextAttempts = in.AttemptCount
	}
	_, err = tx.Exec(`
UPDATE coverage_claims SET
    status = $2,
    outcome = $3,
    evidence_node_id = $4,
    intent_id = $5,
    method = $6,
    reason = $7,
    approved_by = $8,
    approved_at = $9,
    attempt_count = $10,
    last_attempt_at = $11,
    blocked_until = $12,
    source = $13,
    created_by = NULLIF($14,''),
    evidence_history = $15::jsonb,
    updated_at = now()
WHERE id = $1`,
		existingID, in.Status, outcomeArg, in.EvidenceNodeID, in.IntentID,
		methodArg, reasonArg, approvedBy, approvedAt, nextAttempts, now,
		blockedUntil, in.Source, strings.TrimSpace(in.CreatedBy), string(histJSON),
	)
	return existingID, err
}

type ApproveCoverageClaimInput struct {
	TaskID     int64
	ClaimID    int64
	AssetID    int64
	Domain     string
	ApprovedBy string
	ActorRole  string // planner | human
	Reason     string
	Language   locale.Lang
}

func isWorkerActorName(actor string) bool {
	s := strings.ToLower(strings.TrimSpace(actor))
	return s == CoverageSourceWorker || s == CoverageSourceAutomatic || strings.HasPrefix(s, "work#")
}

// ApproveCoverageClaim approves a pending not_applicable proposal for planner/human actors.
func (s *AssetStore) ApproveCoverageClaim(taskID, claimID int64, approvedBy string) error {
	role := CoverageSourceHuman
	if strings.EqualFold(strings.TrimSpace(approvedBy), CoverageSourcePlanner) {
		role = CoverageSourcePlanner
	} else if isWorkerActorName(approvedBy) {
		role = CoverageSourceWorker
	}
	_, err := s.ApproveCoverageClaimRecord(ApproveCoverageClaimInput{
		TaskID:     taskID,
		ClaimID:    claimID,
		ApprovedBy: approvedBy,
		ActorRole:  role,
		Reason:     "Verified not_applicable proposal",
	})
	return err
}

// ApproveCoverageClaimRecord validates and approves a pending not_applicable claim,
// preserving proposal evidence and appending the pre-approval snapshot to evidence_history.
func (s *AssetStore) ApproveCoverageClaimRecord(in ApproveCoverageClaimInput) (*CoverageClaimRecord, error) {
	approvedBy := strings.TrimSpace(in.ApprovedBy)
	actorRole := strings.TrimSpace(in.ActorRole)
	approvalNote := strings.TrimSpace(in.Reason)
	inDomain := strings.TrimSpace(in.Domain)

	if in.TaskID <= 0 || approvedBy == "" {
		return nil, locale.Errorf("%w: task_id, claim_id, and approved_by are required", ErrCoverageClaimInvalid)
	}
	if in.ClaimID <= 0 && (in.AssetID <= 0 || !ValidCoverageDomain(inDomain)) {
		return nil, locale.Errorf("%w: claim_id or (asset_id, domain) is required", ErrCoverageClaimInvalid)
	}
	if inDomain != "" && !ValidCoverageDomain(inDomain) {
		return nil, locale.Errorf("%w: unknown domain %q", ErrCoverageClaimInvalid, inDomain)
	}
	if (actorRole != CoverageSourcePlanner && actorRole != CoverageSourceHuman) || isWorkerActorName(approvedBy) {
		return nil, locale.Errorf("%w: only planner or human actors can approve not_applicable claims", ErrCoverageClaimInvalid)
	}
	if !IsValidCoverageRationale(approvalNote) {
		return nil, locale.Errorf("%w: approval reason must be concrete and non-empty", ErrCoverageClaimInvalid)
	}

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
		return nil, err
	}
	enabled, err := DomainCoverageEnabledTx(tx, in.TaskID)
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, locale.Errorf("%w: domain coverage is disabled for task %d", ErrCoverageDomainDisabled, in.TaskID)
	}

	var (
		claimID          int64
		assetID          int64
		domain           string
		status           string
		existingOutcome  sql.NullString
		existingEvID     sql.NullInt64
		existingIntentID sql.NullInt64
		existingMethod   sql.NullString
		existingReason   sql.NullString
		existingApprBy   sql.NullString
		existingApprAt   sql.NullTime
		existingSource   string
		existingCreated  sql.NullString
		existingHistory  []byte
		existingUpdated  time.Time
	)
	const selectCols = `SELECT id, asset_id, domain, status, outcome, evidence_node_id, intent_id,
       method, reason, approved_by, approved_at, source, created_by, evidence_history, updated_at
FROM coverage_claims`
	if in.ClaimID > 0 {
		err = tx.QueryRow(selectCols+` WHERE id=$1 AND task_id=$2 FOR UPDATE`, in.ClaimID, in.TaskID).Scan(
			&claimID, &assetID, &domain, &status, &existingOutcome, &existingEvID, &existingIntentID,
			&existingMethod, &existingReason, &existingApprBy, &existingApprAt,
			&existingSource, &existingCreated, &existingHistory, &existingUpdated,
		)
	} else {
		err = tx.QueryRow(selectCols+` WHERE task_id=$1 AND asset_id=$2 AND domain=$3 FOR UPDATE`, in.TaskID, in.AssetID, inDomain).Scan(
			&claimID, &assetID, &domain, &status, &existingOutcome, &existingEvID, &existingIntentID,
			&existingMethod, &existingReason, &existingApprBy, &existingApprAt,
			&existingSource, &existingCreated, &existingHistory, &existingUpdated,
		)
	}
	if err == sql.ErrNoRows {
		if in.ClaimID > 0 {
			return nil, locale.Errorf("%w: claim %d not found", ErrCoverageClaimNotFound, in.ClaimID)
		}
		return nil, locale.Errorf("%w: claim for (%d, %s) not found", ErrCoverageClaimNotFound, in.AssetID, inDomain)
	}
	if err != nil {
		return nil, err
	}
	if (in.AssetID > 0 && assetID != in.AssetID) || (inDomain != "" && domain != inDomain) {
		return nil, locale.Errorf("%w: claim %d does not match requested asset/domain", ErrCoverageClaimInvalid, claimID)
	}
	if status != CoverageStatusNotApplicable {
		return nil, locale.Errorf("%w: only not_applicable claims require approval", ErrCoverageClaimInvalid)
	}
	if existingApprBy.Valid || existingApprAt.Valid {
		return nil, locale.Errorf("%w: claim %d is already approved", ErrCoverageClaimAlreadyApproved, claimID)
	}

	var alreadyCovered bool
	if err := tx.QueryRow(`WITH `+domainCoverageScopeCTE+`
SELECT EXISTS (
  SELECT 1 FROM coverage_claims c
  JOIN context_tasks ctx ON ctx.task_id = c.task_id
  WHERE c.asset_id = $2 AND c.domain = $3 AND c.status = 'covered'
)`, in.TaskID, assetID, domain).Scan(&alreadyCovered); err != nil {
		return nil, err
	}
	if alreadyCovered {
		return nil, locale.Errorf("%w: pair (%d, %s) is already covered in task context", ErrCoverageClaimDowngrade, assetID, domain)
	}

	scopedAssets, err := loadScopedAssetsTx(tx, in.Language, in.TaskID, []int64{assetID})
	if err != nil {
		return nil, err
	}
	asset := scopedAssets[assetID]
	if !DomainApplicableToAsset(asset, domain) {
		return nil, locale.Errorf("%w: domain %q is not applicable to asset %d (%s)", ErrCoverageClaimInvalid, domain, asset.ID, asset.Type)
	}

	proposalReason := strings.TrimSpace(existingReason.String)
	if proposalReason == "" || !existingEvID.Valid || existingEvID.Int64 <= 0 {
		return nil, locale.Errorf("%w: not_applicable approval requires concrete reason and evidence", ErrCoverageClaimInvalid)
	}
	_, nodeEv, _, err := verifyEvidenceNodeTx(tx, in.TaskID, existingEvID.Int64, assetID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(nodeEv) == "" {
		return nil, locale.Errorf("%w: not_applicable approval requires concrete reason and evidence", ErrCoverageClaimInvalid)
	}

	var history []CoverageClaimHistoryEntry
	if len(existingHistory) > 0 {
		_ = json.Unmarshal(existingHistory, &history)
	}
	evIDCopy := existingEvID.Int64
	prevEntry := CoverageClaimHistoryEntry{
		Action:         "proposed",
		Status:         status,
		Outcome:        existingOutcome.String,
		EvidenceNodeID: &evIDCopy,
		Method:         existingMethod.String,
		Reason:         proposalReason,
		ApprovalState:  CoverageApprovalPending,
		Source:         existingSource,
		CreatedBy:      existingCreated.String,
		RecordedAt:     existingUpdated.UTC(),
	}
	if existingIntentID.Valid {
		v := existingIntentID.Int64
		prevEntry.IntentID = &v
	}
	history = append(history, prevEntry)
	histJSON, _ := json.Marshal(history)

	nextReason := proposalReason
	if approvalNote != "" && approvalNote != proposalReason {
		nextReason = proposalReason + " | Approved: " + approvalNote
	}

	if _, err := tx.Exec(`
UPDATE coverage_claims
SET approved_by = $2,
    approved_at = now(),
    reason = $3,
    evidence_history = $4::jsonb,
    updated_at = now()
WHERE id = $1`, claimID, approvedBy, nextReason, string(histJSON)); err != nil {
		return nil, err
	}

	rec, err := loadCoverageClaimByIDTx(tx, in.TaskID, claimID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return rec, nil
}

func loadCoverageClaimByIDTx(tx *sql.Tx, taskID, claimID int64) (*CoverageClaimRecord, error) {
	var rec CoverageClaimRecord
	var evID, intentID sql.NullInt64
	var approvedAt, lastAttemptAt, blockedUntil sql.NullTime
	var historyRaw []byte
	err := tx.QueryRow(`
SELECT c.id, c.task_id, c.asset_id, a.type,
       COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS asset_label,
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
       c.evidence_history,
       c.created_at,
       c.updated_at
FROM coverage_claims c
JOIN assets a ON a.id = c.asset_id
LEFT JOIN exploration_nodes ev ON ev.id = c.evidence_node_id
LEFT JOIN exploration_nodes it ON it.id = c.intent_id
WHERE c.id = $1 AND c.task_id = $2`, claimID, taskID).Scan(
		&rec.ID, &rec.TaskID, &rec.AssetID, &rec.AssetType, &rec.AssetLabel,
		&rec.Domain, &rec.Status, &rec.Outcome,
		&evID, &rec.EvidenceKind, &rec.EvidenceSummary, &rec.EvidenceText, &rec.EvidenceConfidence,
		&intentID, &rec.IntentSummary,
		&rec.Method, &rec.Reason, &rec.ApprovedBy, &approvedAt,
		&rec.AttemptCount, &lastAttemptAt, &blockedUntil,
		&rec.Source, &rec.CreatedBy, &historyRaw, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if evID.Valid {
		v := evID.Int64
		rec.EvidenceNodeID = &v
	}
	if intentID.Valid {
		v := intentID.Int64
		rec.IntentID = &v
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
		if rec.ApprovedBy != "" && rec.ApprovedAt != nil {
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
	return &rec, nil
}

// RecordFactWithCoverage persists a fact node, its anchors, its intent->yields->fact edge,
// and all coverage claims in a single transaction locked with LockTaskEvidenceTx.
func (s *ExplorationStore) RecordFactWithCoverage(in RecordFactWithCoverageInput) (int64, error) {
	if strings.TrimSpace(in.Summary) == "" {
		return 0, locale.Errorf("summary cannot be empty")
	}
	if in.ExplorationID <= 0 {
		in.ExplorationID = s.expID
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	if in.TaskID > 0 {
		if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
			return 0, err
		}
	}

	domainEnabled := false
	if in.TaskID > 0 {
		domainEnabled, err = DomainCoverageEnabledTx(tx, in.TaskID)
		if err != nil {
			return 0, err
		}
	}
	claims := in.Claims
	if !domainEnabled {
		claims = nil
	}

	effectiveIntent := in.IntentID
	if in.Role == CoverageSourceWorker && len(claims) > 0 {
		if in.OwnerNodeID <= 0 {
			return 0, locale.Errorf("%w: worker claims require an assigned intent ownerNode", ErrCoverageClaimInvalid)
		}
		if effectiveIntent <= 0 {
			effectiveIntent = in.OwnerNodeID
		}
		if effectiveIntent != in.OwnerNodeID {
			return 0, locale.Errorf("%w: worker intent_id %d does not match assigned intent %d", ErrCoverageClaimInvalid, effectiveIntent, in.OwnerNodeID)
		}
	}

	var intentPayloadRaw []byte
	if effectiveIntent > 0 {
		err := tx.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, effectiveIntent, in.ExplorationID).Scan(&intentPayloadRaw)
		if err == sql.ErrNoRows {
			return 0, locale.Errorf("intent_id must belong to this task; associated-task intents are read-only")
		}
		if err != nil {
			return 0, err
		}
	}

	// Enforce worker binding to intent's coverage_targets or authorized asset set.
	if in.Role == CoverageSourceWorker && len(claims) > 0 {
		if err := validateWorkerClaimBindingTx(tx, effectiveIntent, intentPayloadRaw, claims); err != nil {
			return 0, err
		}
	}

	payload := map[string]any{"summary": in.Summary}
	if in.Detail != "" {
		payload["detail"] = in.Detail
	}
	if e := strings.TrimSpace(in.Evidence); e != "" {
		payload["evidence"] = e
	}
	if c := strings.TrimSpace(in.Confidence); c != "" {
		payload["confidence"] = c
	}
	rawPayload, _ := json.Marshal(payload)

	var factID int64
	if err := tx.QueryRow(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'fact', $2, 5, 'confirmed', $3) RETURNING id`,
		in.ExplorationID, string(rawPayload), in.Worker).Scan(&factID); err != nil {
		return 0, err
	}
	if testFactCoverageFaultHook != nil {
		if err := testFactCoverageFaultHook("after_node"); err != nil {
			return 0, err
		}
	}

	anchors := dedupePositiveIDs(in.AssetIDs)
	anchorSet := make(map[int64]bool, len(anchors))
	for _, aid := range anchors {
		anchorSet[aid] = true
		if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, factID, aid); err != nil {
			return 0, err
		}
		if testFactCoverageFaultHook != nil {
			if err := testFactCoverageFaultHook("after_anchor"); err != nil {
				return 0, err
			}
		}
	}

	if effectiveIntent > 0 {
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
			in.ExplorationID, effectiveIntent, RelYields, factID); err != nil {
			return 0, err
		}
		if testFactCoverageFaultHook != nil {
			if err := testFactCoverageFaultHook("after_yields"); err != nil {
				return 0, err
			}
		}
	}

	if len(claims) > 0 {
		seenPairs := make(map[string]bool, len(claims))
		claimAssetIDs := make([]int64, 0, len(claims))
		for _, c := range claims {
			if c.AssetID <= 0 || strings.TrimSpace(c.Domain) == "" {
				return 0, locale.Errorf("%w: each coverage entry requires asset_id and domain", ErrCoverageClaimInvalid)
			}
			key := fmt.Sprintf("%d:%s", c.AssetID, c.Domain)
			if seenPairs[key] {
				return 0, locale.Errorf("%w: duplicate coverage pair (%d, %s) in one fact", ErrCoverageClaimInvalid, c.AssetID, c.Domain)
			}
			seenPairs[key] = true
			claimAssetIDs = append(claimAssetIDs, c.AssetID)
		}
		scopedAssets, err := loadScopedAssetsTx(tx, in.Language, in.TaskID, claimAssetIDs)
		if err != nil {
			return 0, err
		}

		source := in.Role
		if source != CoverageSourceWorker && source != CoverageSourcePlanner && source != CoverageSourceHuman {
			source = CoverageSourceWorker
		}
		var intentPtr *int64
		if effectiveIntent > 0 {
			v := effectiveIntent
			intentPtr = &v
		}

		for _, c := range claims {
			if c.Status == CoverageStatusCovered && !anchorSet[c.AssetID] {
				return 0, locale.Errorf("%w: covered claim asset %d must be included in fact asset_ids", ErrCoverageClaimInvalid, c.AssetID)
			}
			if c.Status == CoverageStatusNotApplicable && !anchorSet[c.AssetID] {
				return 0, locale.Errorf("%w: not_applicable claim asset %d must be included in fact asset_ids", ErrCoverageClaimInvalid, c.AssetID)
			}
			evPtr := &factID
			if _, err := upsertCoverageClaimTx(tx, scopedAssets[c.AssetID], CoverageClaimInput{
				TaskID:                in.TaskID,
				AssetID:               c.AssetID,
				Domain:                c.Domain,
				Status:                c.Status,
				Outcome:               c.Outcome,
				EvidenceNodeID:        evPtr,
				IntentID:              intentPtr,
				Method:                c.Method,
				Reason:                c.Reason,
				Source:                source,
				CreatedBy:             in.Worker,
				ApprovedBy:            in.Worker,
				AttemptCount:          c.AttemptCount,
				BlockedUntil:          c.BlockedUntil,
				EvidenceText:          in.Evidence,
				Confidence:            in.Confidence,
				Language:              in.Language,
				SkipEvidenceNodeCheck: true, // newly inserted fact in this same tx; anchor checked above
			}); err != nil {
				return 0, err
			}
			if testFactCoverageFaultHook != nil {
				if err := testFactCoverageFaultHook("after_claim"); err != nil {
					return 0, err
				}
			}
		}
	}

	return factID, tx.Commit()
}

func validateWorkerClaimBindingTx(tx *sql.Tx, intentID int64, payloadRaw []byte, claims []FactCoverageClaimInput) error {
	var parsed struct {
		AssetIDs        []int64          `json:"asset_ids"`
		CoverageTargets []CoverageTarget `json:"coverage_targets"`
	}
	_ = json.Unmarshal(payloadRaw, &parsed)

	if len(parsed.CoverageTargets) > 0 {
		allowedPairs := make(map[string]bool, len(parsed.CoverageTargets))
		for _, ct := range parsed.CoverageTargets {
			allowedPairs[fmt.Sprintf("%d:%s", ct.AssetID, ct.Domain)] = true
		}
		for _, c := range claims {
			if !allowedPairs[fmt.Sprintf("%d:%s", c.AssetID, c.Domain)] {
				return locale.Errorf("%w: pair (%d, %s) is not in assigned intent #%d coverage_targets", ErrCoverageClaimInvalid, c.AssetID, c.Domain, intentID)
			}
		}
		return nil
	}

	// Untagged intent: constrain claims to the intent's explicitly authorized assets and cap fan-out.
	if len(claims) > MaxCoverageTargetsPerIntent {
		return locale.Errorf("%w: untagged intent #%d cannot authorize %d domain claims in one fact (max %d)", ErrCoverageClaimInvalid, intentID, len(claims), MaxCoverageTargetsPerIntent)
	}
	allowedAssets := make(map[int64]bool, len(parsed.AssetIDs))
	for _, id := range parsed.AssetIDs {
		if id > 0 {
			allowedAssets[id] = true
		}
	}
	rows, err := tx.Query(`SELECT asset_id FROM exploration_anchors WHERE node_id=$1`, intentID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		allowedAssets[id] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range claims {
		if !allowedAssets[c.AssetID] {
			return locale.Errorf("%w: asset %d is not authorized by assigned intent #%d", ErrCoverageClaimInvalid, c.AssetID, intentID)
		}
	}
	return nil
}

// CreateIntentWithCoverage creates an intent node, links parents/origin, and atomically
// validates and reserves coverage_targets in coverage_reservations inside one task-locked transaction.
func (s *ExplorationStore) CreateIntentWithCoverage(in CreateIntentWithCoverageInput) (int64, error) {
	if strings.TrimSpace(in.Summary) == "" {
		return 0, locale.Errorf("summary cannot be empty")
	}
	if in.ExplorationID <= 0 {
		in.ExplorationID = s.expID
	}
	if in.Priority == 0 {
		in.Priority = 5
	}
	if in.Origin == "" {
		in.Origin = "planner"
	}
	ttl := in.ReservationTTL
	if ttl <= 0 {
		ttl = DefaultCoverageReservationTTL
	}

	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	if in.TaskID > 0 {
		if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
			return 0, err
		}
	}

	// Validate parent anchors (fact/finding in task or direct source tasks).
	parents := dedupePositiveIDs(in.ParentIDs)
	for _, pidv := range parents {
		var kind string
		err := tx.QueryRow(`WITH `+domainCoverageScopeCTE+`
SELECT n.kind FROM exploration_nodes n
JOIN context_tasks ctx ON ctx.exploration_id = n.exploration_id
WHERE n.id = $2`, in.TaskID, pidv).Scan(&kind)
		if err == sql.ErrNoRows && in.TaskID <= 0 {
			err = tx.QueryRow(`SELECT kind FROM exploration_nodes WHERE id=$1 AND exploration_id=$2`, pidv, in.ExplorationID).Scan(&kind)
		}
		if err == sql.ErrNoRows {
			return 0, locale.Errorf("parent_id %d does not exist in this task or directly associated tasks. parent_ids must reference existing fact/finding nodes; leave it empty for a new top-level direction.", pidv)
		}
		if err != nil {
			return 0, err
		}
		if kind != KindFact && kind != KindFinding {
			return 0, locale.Errorf("parent_id %d is a %q node and cannot anchor an intent. Only existing fact/finding nodes may anchor intents, not intents/goals/hints. Leave parent_ids empty for a new top-level direction.", pidv, kind)
		}
	}

	domainEnabled := false
	if in.TaskID > 0 {
		domainEnabled, err = DomainCoverageEnabledTx(tx, in.TaskID)
		if err != nil {
			return 0, err
		}
	}
	targets := in.CoverageTargets
	if !domainEnabled {
		targets = nil
	}

	anchors := dedupePositiveIDs(in.AssetIDs)
	anchorSeen := make(map[int64]bool, len(anchors))
	for _, id := range anchors {
		anchorSeen[id] = true
	}

	if len(targets) > 0 {
		if len(targets) > MaxCoverageTargetsPerIntent {
			return 0, locale.Errorf("%w: at most %d coverage targets per intent (got %d)", ErrCoverageClaimInvalid, MaxCoverageTargetsPerIntent, len(targets))
		}
		seenPairs := make(map[string]bool, len(targets))
		targetAssetIDs := make([]int64, 0, len(targets))
		for _, ct := range targets {
			if ct.AssetID <= 0 || !ValidCoverageDomain(ct.Domain) {
				return 0, locale.Errorf("%w: invalid coverage target (%d, %q)", ErrCoverageClaimInvalid, ct.AssetID, ct.Domain)
			}
			k := fmt.Sprintf("%d:%s", ct.AssetID, ct.Domain)
			if seenPairs[k] {
				return 0, locale.Errorf("%w: duplicate coverage target (%d, %s) in one intent", ErrCoverageClaimInvalid, ct.AssetID, ct.Domain)
			}
			seenPairs[k] = true
			targetAssetIDs = append(targetAssetIDs, ct.AssetID)
			if !anchorSeen[ct.AssetID] {
				anchorSeen[ct.AssetID] = true
				anchors = append(anchors, ct.AssetID)
			}
		}

		// Clean expired and terminal-intent reservations before checking collisions.
		if err := purgeStaleReservationsTx(tx, in.TaskID); err != nil {
			return 0, err
		}

		// Validate every target asset against canonical scope + interception + domain applicability.
		scopedAssets, err := loadScopedAssetsTx(tx, in.Language, in.TaskID, targetAssetIDs)
		if err != nil {
			return 0, err
		}
		for _, ct := range targets {
			if !DomainApplicableToAsset(scopedAssets[ct.AssetID], ct.Domain) {
				return 0, locale.Errorf("%w: domain %q is not applicable to asset %d (%s)", ErrCoverageClaimInvalid, ct.Domain, ct.AssetID, scopedAssets[ct.AssetID].Type)
			}
		}
		// Also check interception on any additional asset_ids supplied alongside coverage_targets.
		extraAssets, err := loadAssetsByIDsTx(tx, anchors)
		if err != nil {
			return 0, err
		}
		if hits, err := checkAssetsInterceptTx(tx, in.Language, in.TaskID, extraAssets); err != nil {
			return 0, err
		} else if len(hits) > 0 {
			return 0, locale.Errorf("%w: %s", ErrCoverageScopeDenied, hits[0].DescribeForLanguage(in.Language))
		}

		for _, ct := range targets {
			var holder int64
			err := tx.QueryRow(`SELECT intent_id FROM coverage_reservations WHERE task_id=$1 AND asset_id=$2 AND domain=$3`,
				in.TaskID, ct.AssetID, ct.Domain).Scan(&holder)
			if err == nil {
				return 0, locale.Errorf("%w: pair (%d, %s) reserved by intent #%d", ErrCoverageReservationConflict, ct.AssetID, ct.Domain, holder)
			}
			if err != sql.ErrNoRows {
				return 0, err
			}
		}
	} else if len(anchors) > 0 {
		allAssets, err := loadAssetsByIDsTx(tx, anchors)
		if err != nil {
			return 0, err
		}
		if hits, err := checkAssetsInterceptTx(tx, in.Language, in.TaskID, allAssets); err != nil {
			return 0, err
		} else if len(hits) > 0 {
			return 0, locale.Errorf("%w: %s", ErrCoverageScopeDenied, hits[0].DescribeForLanguage(in.Language))
		}
	}

	payload := map[string]any{"summary": in.Summary}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if len(targets) > 0 {
		payload["coverage_targets"] = targets
	}
	rawPayload, _ := json.Marshal(payload)

	var intentID int64
	if err := tx.QueryRow(`
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'intent', $2, $3, 'open', $4) RETURNING id`,
		in.ExplorationID, string(rawPayload), in.Priority, in.Origin).Scan(&intentID); err != nil {
		return 0, err
	}
	for _, aid := range anchors {
		if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, intentID, aid); err != nil {
			return 0, err
		}
	}
	for _, p := range parents {
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
			in.ExplorationID, p, RelDerivedFrom, intentID); err != nil {
			return 0, err
		}
	}
	if len(parents) == 0 {
		var originID int64
		if err := tx.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, in.ExplorationID).Scan(&originID); err == nil && originID > 0 {
			if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
				in.ExplorationID, originID, RelDerivedFrom, intentID); err != nil {
				return 0, err
			}
		}
	}

	if len(targets) > 0 {
		ttlSecs := ttl.Seconds()
		for _, ct := range targets {
			if _, err := tx.Exec(`
INSERT INTO coverage_reservations(task_id, asset_id, domain, intent_id, expires_at)
VALUES ($1, $2, $3, $4, now() + ($5::double precision * interval '1 second'))`,
				in.TaskID, ct.AssetID, ct.Domain, intentID, ttlSecs); err != nil {
				return 0, locale.Errorf("%w: %s", ErrCoverageReservationConflict, err.Error())
			}
		}
	}

	return intentID, tx.Commit()
}

func isActiveIntentState(state string) bool {
	return state == "open" || state == "running" || state == "paused"
}

func renewIntentReservationsTx(tx *sql.Tx, intentID int64, ttl time.Duration) (int64, error) {
	if ttl <= 0 {
		ttl = DefaultCoverageReservationTTL
	}
	res, err := tx.Exec(`
UPDATE coverage_reservations
SET expires_at = GREATEST(expires_at, now() + ($2::double precision * interval '1 second'))
WHERE intent_id = $1`, intentID, ttl.Seconds())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RenewIntentReservations extends active coverage reservations for one non-terminal intent,
// locking the intent row first to serialize cleanly against terminal reservation release.
func (s *ExplorationStore) RenewIntentReservations(intentID int64, ttl time.Duration) (int64, error) {
	if s == nil || s.db == nil || intentID <= 0 {
		return 0, nil
	}
	if ttl <= 0 {
		ttl = DefaultCoverageReservationTTL
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var state string
	err = tx.QueryRow(`
SELECT state FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='intent'
FOR UPDATE`, intentID, s.expID).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !isActiveIntentState(state)) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n, err := renewIntentReservationsTx(tx, intentID, ttl)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// RenewOpenIntentReservations extends live (unexpired) reservations held by queued open intents
// in an active task without resurrecting stale or dead reservations.
func (s *ExplorationStore) RenewOpenIntentReservations(taskID int64, ttl time.Duration) (int64, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return 0, nil
	}
	if ttl <= 0 {
		ttl = DefaultCoverageReservationTTL
	}
	res, err := s.db.Exec(`
WITH live_open AS (
  SELECT id FROM exploration_nodes
  WHERE exploration_id = $2 AND kind = 'intent' AND state = 'open'
  FOR UPDATE SKIP LOCKED
)
UPDATE coverage_reservations r
SET expires_at = GREATEST(r.expires_at, now() + ($3::double precision * interval '1 second'))
FROM live_open o
WHERE r.task_id = $1 AND r.intent_id = o.id AND r.expires_at > now()`,
		taskID, s.expID, ttl.Seconds())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func purgeStaleReservationsTx(tx *sql.Tx, taskID int64) error {
	// Lock expired rows in deterministic id order so concurrent purges stay deadlock-free.
	if _, err := tx.Exec(`DELETE FROM coverage_reservations
WHERE id IN (
  SELECT id FROM coverage_reservations WHERE task_id=$1 AND expires_at <= now() ORDER BY id FOR UPDATE
)`, taskID); err != nil {
		return err
	}
	_, err := tx.Exec(`
DELETE FROM coverage_reservations r
USING exploration_nodes n
WHERE r.task_id=$1 AND r.intent_id=n.id AND n.state NOT IN ('open','running','paused')`, taskID)
	return err
}

// ReacquireIntentReservationsTx re-establishes coverage reservations for an active
// intent with coverage_targets when its live reservation rows are missing.
func ReacquireIntentReservationsTx(tx *sql.Tx, expID, intentID int64, strict bool) error {
	var rawPayload []byte
	if err := tx.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, intentID, expID).Scan(&rawPayload); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	var parsed struct {
		CoverageTargets []CoverageTarget `json:"coverage_targets"`
	}
	if json.Unmarshal(rawPayload, &parsed) != nil || len(parsed.CoverageTargets) == 0 {
		return nil
	}
	// Lock the task row before writing coverage_reservations to match CreateIntentWithCoverage's lock order.
	var taskID int64
	if err := tx.QueryRow(`SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL FOR UPDATE`, expID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	enabled, err := DomainCoverageEnabledTx(tx, taskID)
	if err != nil || !enabled {
		return err
	}
	if err := purgeStaleReservationsTx(tx, taskID); err != nil {
		return err
	}
	ttlSecs := DefaultCoverageReservationTTL.Seconds()
	for _, ct := range parsed.CoverageTargets {
		if ct.AssetID <= 0 || !ValidCoverageDomain(ct.Domain) {
			continue
		}
		res, err := tx.Exec(`
INSERT INTO coverage_reservations(task_id, asset_id, domain, intent_id, expires_at)
VALUES ($1,$2,$3,$4,now() + ($5::double precision * interval '1 second'))
ON CONFLICT (task_id, asset_id, domain) DO NOTHING`,
			taskID, ct.AssetID, ct.Domain, intentID, ttlSecs)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var holder int64
			if err := tx.QueryRow(`SELECT intent_id FROM coverage_reservations WHERE task_id=$1 AND asset_id=$2 AND domain=$3`, taskID, ct.AssetID, ct.Domain).Scan(&holder); err == nil {
				if holder == intentID {
					_, _ = tx.Exec(`
UPDATE coverage_reservations
SET expires_at = GREATEST(expires_at, now() + ($4::double precision * interval '1 second'))
WHERE task_id=$1 AND asset_id=$2 AND domain=$3`, taskID, ct.AssetID, ct.Domain, ttlSecs)
				} else if strict {
					return locale.Errorf("%w: pair (%d, %s) is already reserved by intent #%d", ErrCoverageReservationConflict, ct.AssetID, ct.Domain, holder)
				}
			}
		}
	}
	return nil
}

// SyncFindingCoverageClaimTx synchronizes automatic domain coverage claims for one finding
// inside the caller's transaction (used by RecordFindingTx, SetFindingStatusTx, and node dismissal).
func SyncFindingCoverageClaimTx(ctx context.Context, tx *sql.Tx, findingID int64, primaryAssetID int64) (FindingCoverageSyncResult, error) {
	var (
		taskID    sql.NullInt64
		nodeID    sql.NullInt64
		vulnclass string
		evidence  string
		worker    string
		status    string
		aidsRaw   []byte
	)
	err := tx.QueryRowContext(ctx, `SELECT task_id, node_id, vulnclass, evidence, worker, COALESCE(status,'pending'), asset_ids
FROM findings WHERE id=$1`, findingID).Scan(&taskID, &nodeID, &vulnclass, &evidence, &worker, &status, &aidsRaw)
	if err == sql.ErrNoRows {
		return FindingCoverageSyncResult{Status: "skipped_not_found"}, nil
	}
	if err != nil {
		return FindingCoverageSyncResult{}, err
	}
	if !taskID.Valid || taskID.Int64 <= 0 || !nodeID.Valid || nodeID.Int64 <= 0 {
		return FindingCoverageSyncResult{Status: "skipped_no_task"}, nil
	}
	enabled, err := DomainCoverageEnabledTx(tx, taskID.Int64)
	if err != nil {
		return FindingCoverageSyncResult{}, err
	}
	if !enabled {
		return FindingCoverageSyncResult{Status: "skipped_disabled"}, nil
	}

	var nodeState string
	err = tx.QueryRowContext(ctx, `SELECT state FROM exploration_nodes WHERE id=$1`, nodeID.Int64).Scan(&nodeState)
	if err == sql.ErrNoRows {
		return FindingCoverageSyncResult{Status: "skipped_no_node"}, nil
	}
	if err != nil {
		return FindingCoverageSyncResult{}, err
	}

	// Revoke automatic finding claims when status is unconfirmed/false_positive/ignored/duplicate or node is dismissed.
	if !IsConfirmedFindingStatus(status) || nodeState == "dismissed" {
		revoked, err := revokeFindingCoverageClaimsTx(ctx, tx, taskID.Int64, nodeID.Int64)
		if err != nil {
			return FindingCoverageSyncResult{}, err
		}
		if revoked > 0 {
			return FindingCoverageSyncResult{Status: "revoked", Note: "Automatic finding coverage claim revoked after finding disposition change"}, nil
		}
		return FindingCoverageSyncResult{Status: "skipped_unconfirmed", Note: "Finding is not confirmed; automatic coverage claim not created"}, nil
	}

	if strings.TrimSpace(evidence) == "" {
		return FindingCoverageSyncResult{Status: "skipped_no_evidence", Note: "Finding lacks concrete evidence; automatic coverage claim skipped"}, nil
	}
	domain, ok := MapVulnClassToDomain(vulnclass)
	if !ok {
		return FindingCoverageSyncResult{Status: "skipped_unknown_vulnclass", Note: "Unrecognized vulnerability class; automatic coverage claim skipped"}, nil
	}

	var assetIDs []int64
	_ = json.Unmarshal(aidsRaw, &assetIDs)
	assetIDs = dedupePositiveIDs(assetIDs)
	if len(assetIDs) == 0 {
		return FindingCoverageSyncResult{Status: "skipped_no_asset", Note: "No affected asset supplied"}, nil
	}

	targetAssetID, reason := resolveSingleFindingAssetTx(ctx, tx, findingID, assetIDs, primaryAssetID)
	if targetAssetID <= 0 {
		return FindingCoverageSyncResult{Status: "skipped_multi_asset", Note: reason}, nil
	}

	scopedAssets, err := loadScopedAssetsTx(tx, locale.En, taskID.Int64, []int64{targetAssetID})
	if err != nil {
		if errors.Is(err, ErrCoverageScopeDenied) {
			return FindingCoverageSyncResult{Status: "skipped_out_of_scope", Note: err.Error()}, nil
		}
		return FindingCoverageSyncResult{}, err
	}
	asset := scopedAssets[targetAssetID]
	if !DomainApplicableToAsset(asset, domain) {
		return FindingCoverageSyncResult{
			Status: "skipped_inapplicable",
			Note:   fmt.Sprintf("Domain %s is not applicable to asset %d (%s)", domain, asset.ID, asset.Type),
		}, nil
	}

	var intentID sql.NullInt64
	_ = tx.QueryRowContext(ctx, `
SELECT e.src_id FROM exploration_edges e
JOIN exploration_nodes n ON n.id = e.src_id AND n.kind = 'intent'
WHERE e.dst_id = $1 AND e.rel = 'yields'
ORDER BY e.src_id LIMIT 1`, nodeID.Int64).Scan(&intentID)
	var intentPtr *int64
	if intentID.Valid {
		v := intentID.Int64
		intentPtr = &v
	}

	evNodeID := nodeID.Int64
	_, err = upsertCoverageClaimTx(tx, asset, CoverageClaimInput{
		TaskID:         taskID.Int64,
		AssetID:        targetAssetID,
		Domain:         domain,
		Status:         CoverageStatusCovered,
		Outcome:        CoverageOutcomeFinding,
		EvidenceNodeID: &evNodeID,
		IntentID:       intentPtr,
		Method:         fmt.Sprintf("Confirmed finding (%s)", strings.TrimSpace(vulnclass)),
		Source:         CoverageSourceAutomatic,
		CreatedBy:      worker,
		EvidenceText:   evidence,
		Confidence:     "observed",
		Language:       locale.En,
	})
	if err != nil {
		if errors.Is(err, ErrCoverageClaimDowngrade) {
			return FindingCoverageSyncResult{Status: "skipped_existing_covered", Note: err.Error()}, nil
		}
		return FindingCoverageSyncResult{}, err
	}
	if testFindingCoverageFaultHook != nil {
		if err := testFindingCoverageFaultHook("after_finding_claim"); err != nil {
			return FindingCoverageSyncResult{}, err
		}
	}
	return FindingCoverageSyncResult{Status: "mapped", Domain: domain, AssetID: targetAssetID}, nil
}

func resolveSingleFindingAssetTx(ctx context.Context, tx *sql.Tx, findingID int64, assetIDs []int64, primaryAssetID int64) (int64, string) {
	if len(assetIDs) == 1 {
		return assetIDs[0], ""
	}
	if primaryAssetID > 0 {
		for _, id := range assetIDs {
			if id == primaryAssetID {
				return primaryAssetID, ""
			}
		}
	}
	// Try matching bound traffic URLs to uniquely identify one supplied asset.
	rows, err := tx.QueryContext(ctx, `
SELECT DISTINCT a.id
FROM assets a
JOIN finding_traffic_bindings b ON b.finding_id = $1
JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
WHERE a.id = ANY($2::bigint[])
  AND a.url IS NOT NULL AND a.url <> '' AND s.url = a.url`, findingID, assetIDs)
	if err == nil {
		defer rows.Close()
		var matched []int64
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				matched = append(matched, id)
			}
		}
		if len(matched) == 1 {
			return matched[0], ""
		}
	}
	return 0, "Multiple assets supplied without a single validated affected asset; record explicit worker claims"
}

func revokeFindingCoverageClaimsTx(ctx context.Context, tx *sql.Tx, taskID, nodeID int64) (int, error) {
	rows, err := tx.QueryContext(ctx, `
SELECT id, asset_id, domain, evidence_history
FROM coverage_claims
WHERE task_id=$1 AND evidence_node_id=$2 AND (source='automatic' OR outcome='finding')
FOR UPDATE`, taskID, nodeID)
	if err != nil {
		return 0, err
	}
	type claimRow struct {
		id      int64
		assetID int64
		domain  string
		history []byte
	}
	var targets []claimRow
	for rows.Next() {
		var r claimRow
		if err := rows.Scan(&r.id, &r.assetID, &r.domain, &r.history); err != nil {
			rows.Close()
			return 0, err
		}
		targets = append(targets, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	revoked := 0
	for _, r := range targets {
		// Restore prior valid covered entry from evidence_history if one still exists and is non-dismissed.
		var history []CoverageClaimHistoryEntry
		_ = json.Unmarshal(r.history, &history)
		restored := false
		for i := len(history) - 1; i >= 0; i-- {
			h := history[i]
			if h.Status != CoverageStatusCovered || h.EvidenceNodeID == nil || *h.EvidenceNodeID == nodeID {
				continue
			}
			var kind, state string
			err := tx.QueryRowContext(ctx, `SELECT kind, state FROM exploration_nodes WHERE id=$1`, *h.EvidenceNodeID).Scan(&kind, &state)
			if err != nil || state == "dismissed" {
				continue
			}
			if kind == KindFinding {
				var fStatus string
				if err := tx.QueryRowContext(ctx, `SELECT COALESCE(status,'pending') FROM findings WHERE node_id=$1`, *h.EvidenceNodeID).Scan(&fStatus); err != nil || !IsConfirmedFindingStatus(fStatus) {
					continue
				}
			}
			prevHist, _ := json.Marshal(history[:i])
			_, err = tx.ExecContext(ctx, `
UPDATE coverage_claims SET
    status=$2, outcome=$3, evidence_node_id=$4, intent_id=$5,
    method=$6, reason=NULLIF($7,''), source=$8, created_by=NULLIF($9,''),
    evidence_history=$10::jsonb, updated_at=now()
WHERE id=$1`, r.id, h.Status, h.Outcome, h.EvidenceNodeID, h.IntentID, h.Method, h.Reason, h.Source, h.CreatedBy, string(prevHist))
			if err != nil {
				return revoked, err
			}
			restored = true
			revoked++
			break
		}
		if !restored {
			if _, err := tx.ExecContext(ctx, `DELETE FROM coverage_claims WHERE id=$1`, r.id); err != nil {
				return revoked, err
			}
			revoked++
		}
	}
	return revoked, nil
}
