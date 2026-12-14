package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sebastianmkk/artifex/locale"
)

const (
	CoverageMatrixVersion         = 1
	MaxPlannerCoverageGaps        = 50
	DefaultPlannerCoverageGaps    = 10
	MaxAPICoveragePageSize        = 100
	DefaultAPICoveragePageSize    = 20
	MaxAPICoveragePage            = 10000
	MaxCoverageTargetsPerIntent   = 3
	DefaultCoverageReservationTTL = 2 * time.Hour
	MaxCoverageReservationTTL     = 6 * time.Hour
)

const (
	CoverageStatusCovered       = "covered"
	CoverageStatusPartial       = "partial"
	CoverageStatusNotApplicable = "not_applicable"
	CoverageStatusBlocked       = "blocked"
	CoverageStatusUntested      = "untested"

	CoverageOutcomeFinding = "finding"
	CoverageOutcomeNoIssue = "no_issue"

	CoverageSourceWorker    = "worker"
	CoverageSourcePlanner   = "planner"
	CoverageSourceAutomatic = "automatic"
	CoverageSourceHuman     = "human"

	CoverageApprovalApproved    = "approved"
	CoverageApprovalPending     = "pending"
	CoverageApprovalNotRequired = "not_required"

	CoverageReasonGapsAvailable     = "gaps_available"
	CoverageReasonNoUnreservedGaps  = "no_unreserved_gaps"
	CoverageReasonAllCovered        = "all_covered"
	CoverageReasonNoApplicablePairs = "no_applicable_pairs"
)

var (
	ErrDomainCoverageRequiresCoverage = locale.NewError("domain_coverage_enabled requires coverage_enabled")
	ErrCoverageDomainDisabled         = locale.NewError("domain coverage is disabled")
	ErrCoverageClaimInvalid           = locale.NewError("invalid coverage claim")
	ErrCoverageClaimNotFound          = locale.NewError("coverage claim not found")
	ErrCoverageClaimAlreadyApproved   = locale.NewError("coverage claim is already approved")
	ErrCoverageClaimDowngrade         = locale.NewError("confirmed covered claim cannot be downgraded")
	ErrCoverageReservationConflict    = locale.NewError("coverage target is already reserved by an active intent")
	ErrCoverageScopeDenied            = locale.NewError("asset is outside declared task scope or blocked by interception rules")
	ErrCoverageInvalidFilter          = locale.NewError("invalid coverage filter")
)

func EffectiveCoverageReservationTTL(workerTimeout, taskRemaining time.Duration) time.Duration {
	effective := workerTimeout
	if taskRemaining > 0 && (effective <= 0 || taskRemaining < effective) {
		effective = taskRemaining
	}
	ttl := DefaultCoverageReservationTTL
	if effective > ttl {
		ttl = effective + 15*time.Minute
		if ttl > MaxCoverageReservationTTL {
			ttl = MaxCoverageReservationTTL
		}
	}
	return ttl
}

type CoverageDomainMeta struct {
	Key       string `json:"key"`
	Label     string `json:"label"`
	SortOrder int    `json:"sort_order"`
}

// CoverageDomains is the canonical ordered taxonomy (sort_order 1..9).
var CoverageDomains = []CoverageDomainMeta{
	{Key: "authentication", Label: "Authentication", SortOrder: 1},
	{Key: "access_control", Label: "Access Control", SortOrder: 2},
	{Key: "injection", Label: "Injection", SortOrder: 3},
	{Key: "xss", Label: "XSS", SortOrder: 4},
	{Key: "ssrf", Label: "SSRF", SortOrder: 5},
	{Key: "file_deserialization", Label: "File & Deserialization", SortOrder: 6},
	{Key: "business_logic", Label: "Business Logic", SortOrder: 7},
	{Key: "exposure", Label: "Exposure", SortOrder: 8},
	{Key: "service_surface", Label: "Service Surface", SortOrder: 9},
}

var coverageDomainSet = func() map[string]CoverageDomainMeta {
	m := make(map[string]CoverageDomainMeta, len(CoverageDomains))
	for _, d := range CoverageDomains {
		m[d.Key] = d
	}
	return m
}()

var validCoverageAssetTypes = map[string]bool{
	"root_domain": true,
	"subdomain":   true,
	"ip":          true,
	"app":         true,
	"service":     true,
	"endpoint":    true,
}

func ValidCoverageDomain(key string) bool {
	_, ok := coverageDomainSet[key]
	return ok
}

func ValidCoverageAssetType(typ string) bool {
	return validCoverageAssetTypes[typ]
}

func ValidCoverageStatus(status string) bool {
	switch status {
	case CoverageStatusCovered, CoverageStatusPartial, CoverageStatusNotApplicable, CoverageStatusBlocked:
		return true
	}
	return false
}

func ValidCoverageOutcome(outcome string) bool {
	return outcome == CoverageOutcomeFinding || outcome == CoverageOutcomeNoIssue
}

func EffectiveDomainCoverage(coverageEnabled, domainCoverageEnabled bool) bool {
	return coverageEnabled && domainCoverageEnabled
}

// DomainCoverageEnabled reports the effective domain-coverage switch for a task.
// Unlike CoverageEnabled, this fails closed so missing/legacy rows never activate writes or queries.
func (s *AssetStore) DomainCoverageEnabled(taskID int64) bool {
	if s == nil || s.db == nil || taskID <= 0 {
		return false
	}
	var enabled bool
	err := s.db.QueryRow(
		`SELECT COALESCE(coverage_enabled, true) AND COALESCE(domain_coverage_enabled, false) FROM tasks WHERE id=$1 AND deleted_at IS NULL`,
		taskID,
	).Scan(&enabled)
	return err == nil && enabled
}

func DomainCoverageEnabledTx(tx *sql.Tx, taskID int64) (bool, error) {
	if tx == nil || taskID <= 0 {
		return false, nil
	}
	var enabled bool
	err := tx.QueryRow(
		`SELECT COALESCE(coverage_enabled, true) AND COALESCE(domain_coverage_enabled, false) FROM tasks WHERE id=$1 AND deleted_at IS NULL`,
		taskID,
	).Scan(&enabled)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return enabled, err
}

var (
	authCapableServices = map[string]bool{
		"ssh": true, "rdp": true, "smb": true, "cifs": true, "ftp": true, "ftps": true, "sftp": true,
		"telnet": true, "ldap": true, "ldaps": true, "mysql": true, "mariadb": true, "postgres": true,
		"postgresql": true, "mssql": true, "ms-sql-s": true, "oracle": true, "mongodb": true, "redis": true,
		"memcached": true, "smtp": true, "smtps": true, "imap": true, "imaps": true, "pop3": true, "pop3s": true,
		"vnc": true, "winrm": true, "kerberos": true, "snmp": true, "amqp": true, "mqtt": true, "kafka": true,
		"elasticsearch": true, "etcd": true, "consul": true, "vault": true, "docker": true, "kubernetes": true,
		"grpc": true, "socks5": true, "proxy": true, "http-proxy": true,
	}
	authCapablePorts = map[int]bool{
		21: true, 22: true, 23: true, 25: true, 88: true, 110: true, 139: true, 143: true, 161: true,
		389: true, 445: true, 465: true, 587: true, 636: true, 990: true, 993: true, 995: true,
		1433: true, 1521: true, 2049: true, 2375: true, 2376: true, 3306: true, 3389: true, 5432: true,
		5672: true, 5900: true, 5985: true, 5986: true, 6379: true, 6443: true, 9200: true, 11211: true, 27017: true,
	}
	authCapableTechRE = regexp.MustCompile(`(?i)(ssh|rdp|smb|ftp|ldap|sql|postgres|mongo|redis|auth|oauth|oidc|jwt|saml|kerberos|winrm|vnc|smtp|imap|grpc)`)
	webAppCategories  = map[string]bool{
		"web": true, "web_app": true, "webapp": true, "website": true, "http": true, "api": true, "spa": true,
	}
	httpSchemeRE = regexp.MustCompile(`(?i)^https?://`)
)

// AssetCoverageBucket classifies an asset into its capability matrix bucket.
// Synchronized with coverage_asset_bucket() in db/schema.sql.
func AssetCoverageBucket(a *Asset) string {
	if a == nil {
		return "none"
	}
	extraStr := func(key string) string {
		if a.Extra == nil {
			return ""
		}
		v, _ := a.Extra[key].(string)
		return strings.ToLower(strings.TrimSpace(v))
	}
	switch a.Type {
	case "endpoint":
		return "endpoint8"
	case "service":
		if a.ServiceType == "http" {
			return "all9"
		}
		if len(a.Auth) > 0 || extraStr("auth_capable") == "true" ||
			authCapableServices[strings.ToLower(strings.TrimSpace(a.ServiceName))] ||
			(a.Port != nil && authCapablePorts[*a.Port]) {
			return "auth4"
		}
		for _, tech := range a.Technologies {
			if authCapableTechRE.MatchString(tech) {
				return "auth4"
			}
		}
		return "base2"
	case "app":
		surface := extraStr("surface")
		if httpSchemeRE.MatchString(a.URL) || strings.TrimSpace(a.Method) != "" || len(a.Params) > 0 ||
			webAppCategories[strings.ToLower(strings.TrimSpace(a.Category))] || surface == "web" || surface == "http" {
			return "all9"
		}
		if len(a.Auth) > 0 || extraStr("auth_capable") == "true" {
			return "auth4"
		}
		return "base2"
	case "root_domain", "subdomain", "ip":
		return "base2"
	default:
		return "none"
	}
}

var bucketDomains = map[string][]string{
	"all9":      {"access_control", "authentication", "business_logic", "exposure", "file_deserialization", "injection", "service_surface", "ssrf", "xss"},
	"endpoint8": {"access_control", "authentication", "business_logic", "exposure", "file_deserialization", "injection", "ssrf", "xss"},
	"auth4":     {"access_control", "authentication", "exposure", "service_surface"},
	"base2":     {"exposure", "service_surface"},
}

func ApplicableDomainsForAsset(a *Asset) []string {
	ds := bucketDomains[AssetCoverageBucket(a)]
	if len(ds) == 0 {
		return nil
	}
	out := make([]string, len(ds))
	copy(out, ds)
	return out
}

func DomainApplicableToAsset(a *Asset, domain string) bool {
	for _, d := range bucketDomains[AssetCoverageBucket(a)] {
		if d == domain {
			return true
		}
	}
	return false
}

func AssetCoveragePriority(assetType, serviceType string) int {
	switch assetType {
	case "endpoint":
		return 1
	case "service":
		if serviceType == "http" {
			return 2
		}
		return 4
	case "app":
		return 3
	case "subdomain":
		return 5
	case "ip":
		return 6
	case "root_domain":
		return 7
	default:
		return 8
	}
}

// Canonical declared-scope target CTE shared by domain coverage aggregates,
// gap queries, claim authorization, and evidence checks.
const domainCoverageScopeCTE = `
context_tasks AS (
  SELECT t.id AS task_id, t.exploration_id
  FROM tasks t
  WHERE t.id = $1 AND t.deleted_at IS NULL
  UNION ALL
  SELECT source.id, source.exploration_id
  FROM task_relations relation
  JOIN tasks source ON source.id = relation.source_task_id AND source.deleted_at IS NULL
  WHERE relation.task_id = $1
),
context_scope AS MATERIALIZED (
  SELECT DISTINCT ts.kind, ts.company_id, ts.domain, ts.net, ts.value
  FROM task_scope ts
  JOIN context_tasks ctx ON ctx.task_id = ts.task_id
)`

const domainCoverageTargetIDsCTE = domainCoverageScopeCTE + `,
domain_target_ids AS (
  SELECT a.id FROM assets a JOIN context_scope s ON s.kind='company' AND a.company_id = s.company_id
  UNION
  SELECT a.id FROM assets a JOIN context_scope s ON s.kind='root_domain' AND a.root_domain = s.domain
  UNION
  SELECT a.id FROM assets a JOIN context_scope s ON s.kind='subdomain' AND a.domain = s.domain
  UNION
  SELECT a.id FROM assets a JOIN context_scope s ON s.kind IN ('ip','cidr') AND (s.net >>= try_inet(a.ip) OR s.net >>= try_inet(a.domain))
  UNION
  SELECT a.id FROM assets a JOIN context_scope s ON s.kind='icp' AND (
    lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = s.value
    OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = s.value
  )
)`

type DomainCoverageByDomain struct {
	Domain               string `json:"domain"`
	Label                string `json:"label"`
	Applicable           int    `json:"applicable"`
	Covered              int    `json:"covered"`
	Partial              int    `json:"partial"`
	Untested             int    `json:"untested"`
	Blocked              int    `json:"blocked"`
	NotApplicable        int    `json:"not_applicable"`
	PendingNotApplicable int    `json:"pending_not_applicable,omitempty"`
}

type DomainCoverageSummary struct {
	Enabled              bool                     `json:"enabled"`
	Applicable           int                      `json:"applicable"`
	Covered              int                      `json:"covered"`
	Partial              int                      `json:"partial"`
	Untested             int                      `json:"untested"`
	Blocked              int                      `json:"blocked"`
	NotApplicable        int                      `json:"not_applicable"`
	PendingNotApplicable int                      `json:"pending_not_applicable"`
	InFlight             int                      `json:"in_flight"`
	RetryBlocked         int                      `json:"retry_blocked"`
	Pct                  *float64                 `json:"pct"`
	Reason               string                   `json:"reason"`
	ByDomain             []DomainCoverageByDomain `json:"by_domain"`
}

type CoverageTarget struct {
	AssetID int64  `json:"asset_id"`
	Domain  string `json:"domain"`
}

type CoverageGap struct {
	AssetID                 int64      `json:"asset_id"`
	Type                    string     `json:"type"`
	Label                   string     `json:"label"`
	Domain                  string     `json:"domain"`
	Status                  string     `json:"status"`
	Priority                int        `json:"-"`
	InFlight                bool       `json:"in_flight,omitempty"`
	Reserved                bool       `json:"reserved,omitempty"`
	ReservedIntentID        *int64     `json:"reserved_intent_id,omitempty"`
	ReservedIntentSummary   string     `json:"reserved_intent_summary,omitempty"`
	ReservedIntentState     string     `json:"reserved_intent_state,omitempty"`
	BlockedUntil            *time.Time `json:"blocked_until,omitempty"`
	RetryAfter              *time.Time `json:"retry_after,omitempty"`
	Reason                  string     `json:"reason,omitempty"`
	PendingNAApproval       bool       `json:"pending_na_approval,omitempty"`
	PendingNAClaimID        *int64     `json:"pending_na_claim_id,omitempty"`
	PendingNAEvidenceNodeID *int64     `json:"pending_na_evidence_node_id,omitempty"`
}

type CoverageGapFilter struct {
	Domain              string
	AssetType           string
	Status              string // untested | partial | blocked | retry_blocked | all_open
	UnreservedOnly      bool
	IncludeRetryBlocked bool
	Limit               int
	Page                int
	PageSize            int
	Cursor              string
}

type CoverageGapPage struct {
	Enabled          bool          `json:"enabled"`
	Gaps             []CoverageGap `json:"gaps"`
	RetryBlockedGaps []CoverageGap `json:"retry_blocked_gaps,omitempty"`
	Total            int           `json:"total"`
	Page             int           `json:"page,omitempty"`
	PageSize         int           `json:"page_size,omitempty"`
	HasMore          bool          `json:"has_more"`
	NextCursor       string        `json:"next_cursor,omitempty"`
	InFlight         int           `json:"in_flight"`
	RetryBlocked     int           `json:"retry_blocked"`
	Blocked          int           `json:"blocked"`
	Partial          int           `json:"partial"`
	Untested         int           `json:"untested"`
	Reason           string        `json:"reason"`
}

type CoverageClaimHistoryEntry struct {
	Action         string     `json:"action,omitempty"`
	Status         string     `json:"status"`
	Outcome        string     `json:"outcome,omitempty"`
	EvidenceNodeID *int64     `json:"evidence_node_id,omitempty"`
	IntentID       *int64     `json:"intent_id,omitempty"`
	Method         string     `json:"method,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	ApprovalState  string     `json:"approval_state,omitempty"`
	ApprovedBy     string     `json:"approved_by,omitempty"`
	ApprovedAt     *time.Time `json:"approved_at,omitempty"`
	RevokedBy      string     `json:"revoked_by,omitempty"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	RevokeReason   string     `json:"revoke_reason,omitempty"`
	Source         string     `json:"source"`
	CreatedBy      string     `json:"created_by,omitempty"`
	RecordedAt     time.Time  `json:"recorded_at"`
}

type CoverageClaimRecord struct {
	ID                 int64                       `json:"id"`
	TaskID             int64                       `json:"task_id"`
	Inherited          bool                        `json:"inherited"`
	SourceTaskID       *int64                      `json:"source_task_id,omitempty"`
	AssetID            int64                       `json:"asset_id"`
	AssetType          string                      `json:"asset_type"`
	AssetLabel         string                      `json:"asset_label"`
	Domain             string                      `json:"domain"`
	Status             string                      `json:"status"`
	Outcome            string                      `json:"outcome,omitempty"`
	EvidenceNodeID     *int64                      `json:"evidence_node_id,omitempty"`
	EvidenceKind       string                      `json:"evidence_kind,omitempty"`
	EvidenceSummary    string                      `json:"evidence_summary,omitempty"`
	EvidenceText       string                      `json:"evidence_text,omitempty"`
	EvidenceConfidence string                      `json:"evidence_confidence,omitempty"`
	IntentID           *int64                      `json:"intent_id,omitempty"`
	IntentSummary      string                      `json:"intent_summary,omitempty"`
	Method             string                      `json:"method,omitempty"`
	Reason             string                      `json:"reason,omitempty"`
	ApprovalState      string                      `json:"approval_state"`
	ApprovedBy         string                      `json:"approved_by,omitempty"`
	ApprovedAt         *time.Time                  `json:"approved_at,omitempty"`
	AttemptCount       int                         `json:"attempt_count"`
	LastAttemptAt      *time.Time                  `json:"last_attempt_at,omitempty"`
	BlockedUntil       *time.Time                  `json:"blocked_until,omitempty"`
	RetryAfter         *time.Time                  `json:"retry_after,omitempty"`
	Source             string                      `json:"source"`
	CreatedBy          string                      `json:"created_by,omitempty"`
	EvidenceHistory    []CoverageClaimHistoryEntry `json:"evidence_history,omitempty"`
	CreatedAt          time.Time                   `json:"created_at"`
	UpdatedAt          time.Time                   `json:"updated_at"`
}

type CoverageClaimFilter struct {
	Domain        string
	Status        string
	ApprovalState string
	AssetID       int64
	Page          int
	PageSize      int
}

type CoverageClaimPage struct {
	Enabled  bool                  `json:"enabled"`
	Claims   []CoverageClaimRecord `json:"claims"`
	Total    int                   `json:"total"`
	Page     int                   `json:"page"`
	PageSize int                   `json:"page_size"`
	HasMore  bool                  `json:"has_more"`
}

type coverageCursor struct {
	Priority int
	AssetID  int64
	Domain   string
}

func formatCoverageCursor(priority int, assetID int64, domain string) string {
	return fmt.Sprintf("%d:%d:%s", priority, assetID, domain)
}

func parseCoverageCursor(raw string) (*coverageCursor, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ":")
	if len(parts) != 3 {
		return nil, locale.Errorf("%w: invalid cursor", ErrCoverageInvalidFilter)
	}
	prio, err := strconv.Atoi(parts[0])
	if err != nil || prio < 1 || prio > 8 {
		return nil, locale.Errorf("%w: invalid cursor priority", ErrCoverageInvalidFilter)
	}
	assetID, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || assetID <= 0 {
		return nil, locale.Errorf("%w: invalid cursor asset_id", ErrCoverageInvalidFilter)
	}
	if !ValidCoverageDomain(parts[2]) {
		return nil, locale.Errorf("%w: invalid cursor domain", ErrCoverageInvalidFilter)
	}
	return &coverageCursor{Priority: prio, AssetID: assetID, Domain: parts[2]}, nil
}

// TaskDomainCoverage computes folded (asset_id, domain) coverage over declared scope
// without materializing the full asset x domain cross-product.
func (s *AssetStore) TaskDomainCoverage(taskID int64) (*DomainCoverageSummary, error) {
	summary := &DomainCoverageSummary{
		Enabled:  true,
		ByDomain: make([]DomainCoverageByDomain, len(CoverageDomains)),
	}
	idxByDomain := make(map[string]int, len(CoverageDomains))
	for i, d := range CoverageDomains {
		summary.ByDomain[i] = DomainCoverageByDomain{Domain: d.Key, Label: d.Label}
		idxByDomain[d.Key] = i
	}
	if s == nil || s.db == nil || taskID <= 0 {
		summary.Reason = CoverageReasonNoApplicablePairs
		return summary, nil
	}

	// 1. Count target assets by capability bucket (at most 5 rows).
	bucketRows, err := s.db.Query(`WITH `+domainCoverageTargetIDsCTE+`
SELECT coverage_asset_bucket(
         a.type, a.service_type, a.service_name, a.url, a.method,
         a.port, a.category, a.technologies, a.auth, a.params, a.extra
       ) AS bucket,
       count(*) AS cnt
FROM domain_target_ids t
JOIN assets a ON a.id = t.id
GROUP BY 1`, taskID)
	if err != nil {
		return nil, err
	}
	defer bucketRows.Close()
	for bucketRows.Next() {
		var bucket string
		var cnt int
		if err := bucketRows.Scan(&bucket, &cnt); err != nil {
			return nil, err
		}
		for _, dom := range bucketDomains[bucket] {
			if idx, ok := idxByDomain[dom]; ok {
				summary.ByDomain[idx].Applicable += cnt
			}
		}
	}
	if err := bucketRows.Err(); err != nil {
		return nil, err
	}

	// 2. Fold claims by (asset_id, domain) across local + direct source tasks.
	claimRows, err := s.db.Query(`WITH `+domainCoverageTargetIDsCTE+`,
scoped_claims AS (
  SELECT c.asset_id, c.domain, c.task_id, c.status, c.approved_by, c.approved_at, c.blocked_until
  FROM coverage_claims c
  JOIN context_tasks ctx ON ctx.task_id = c.task_id
  JOIN domain_target_ids t ON t.id = c.asset_id
  JOIN assets a ON a.id = t.id
  WHERE (c.task_id = $1 OR c.status = 'covered')
    AND c.domain = ANY(coverage_applicable_domains(
          a.type, a.service_type, a.service_name, a.url, a.method,
          a.port, a.category, a.technologies, a.auth, a.params, a.extra
        ))
),
folded AS (
  SELECT asset_id, domain,
         bool_or(status = 'covered') AS is_covered,
         bool_or(task_id = $1 AND status = 'not_applicable' AND approved_by IS NOT NULL AND approved_at IS NOT NULL) AS is_na_approved,
         bool_or(task_id = $1 AND status = 'not_applicable' AND (approved_by IS NULL OR approved_at IS NULL)) AS is_na_pending,
         bool_or(task_id = $1 AND status = 'partial') AS is_partial,
         bool_or(task_id = $1 AND status = 'blocked') AS is_blocked,
         bool_or(task_id = $1 AND status = 'blocked' AND blocked_until <= now()) AS is_retry_blocked
  FROM scoped_claims
  GROUP BY asset_id, domain
)
SELECT domain,
       count(*) FILTER (WHERE is_covered) AS covered,
       count(*) FILTER (WHERE NOT is_covered AND is_na_approved) AS not_applicable,
       count(*) FILTER (WHERE NOT is_covered AND NOT is_na_approved AND is_partial) AS partial,
       count(*) FILTER (WHERE NOT is_covered AND NOT is_na_approved AND NOT is_partial AND is_blocked) AS blocked,
       count(*) FILTER (WHERE NOT is_covered AND NOT is_na_approved AND NOT is_partial AND is_retry_blocked) AS retry_blocked,
       count(*) FILTER (WHERE NOT is_covered AND NOT is_na_approved AND NOT is_partial AND NOT is_blocked AND is_na_pending) AS pending_na
FROM folded
GROUP BY domain`, taskID)
	if err != nil {
		return nil, err
	}
	defer claimRows.Close()
	for claimRows.Next() {
		var dom string
		var covered, na, partial, blocked, retryBlocked, pendingNA int
		if err := claimRows.Scan(&dom, &covered, &na, &partial, &blocked, &retryBlocked, &pendingNA); err != nil {
			return nil, err
		}
		if idx, ok := idxByDomain[dom]; ok {
			summary.ByDomain[idx].Covered = covered
			summary.ByDomain[idx].NotApplicable = na
			summary.ByDomain[idx].Partial = partial
			summary.ByDomain[idx].Blocked = blocked
			summary.ByDomain[idx].PendingNotApplicable = pendingNA
			summary.RetryBlocked += retryBlocked
		}
	}
	if err := claimRows.Err(); err != nil {
		return nil, err
	}

	// 3. Count active current-task reservations on actionable (non-covered, non-approved-NA) pairs.
	var inFlightOpen int
	err = s.db.QueryRow(`WITH `+domainCoverageTargetIDsCTE+`
SELECT count(*),
       count(*) FILTER (WHERE NOT EXISTS (
         SELECT 1 FROM coverage_claims cb
         WHERE cb.task_id = $1 AND cb.asset_id = r.asset_id AND cb.domain = r.domain AND cb.status = 'blocked'
       ))
FROM coverage_reservations r
JOIN exploration_nodes n ON n.id = r.intent_id AND n.kind = 'intent' AND n.state IN ('open','running','paused')
JOIN domain_target_ids t ON t.id = r.asset_id
JOIN assets a ON a.id = t.id
WHERE r.task_id = $1
  AND r.expires_at > now()
  AND r.domain = ANY(coverage_applicable_domains(
        a.type, a.service_type, a.service_name, a.url, a.method,
        a.port, a.category, a.technologies, a.auth, a.params, a.extra
      ))
  AND NOT EXISTS (
        SELECT 1 FROM coverage_claims c
        JOIN context_tasks ctx ON ctx.task_id = c.task_id
        WHERE c.asset_id = r.asset_id AND c.domain = r.domain AND c.status = 'covered'
      )
  AND NOT EXISTS (
        SELECT 1 FROM coverage_claims c
        WHERE c.task_id = $1 AND c.asset_id = r.asset_id AND c.domain = r.domain
          AND c.status = 'not_applicable' AND c.approved_by IS NOT NULL AND c.approved_at IS NOT NULL
      )`, taskID).Scan(&summary.InFlight, &inFlightOpen)
	if err != nil {
		return nil, err
	}

	for i := range summary.ByDomain {
		row := &summary.ByDomain[i]
		row.Untested = row.Applicable - row.Covered - row.Partial - row.Blocked - row.NotApplicable
		if row.Untested < 0 {
			row.Untested = 0
		}
		summary.Applicable += row.Applicable
		summary.Covered += row.Covered
		summary.Partial += row.Partial
		summary.Blocked += row.Blocked
		summary.NotApplicable += row.NotApplicable
		summary.PendingNotApplicable += row.PendingNotApplicable
		summary.Untested += row.Untested
	}

	denom := summary.Applicable - summary.NotApplicable
	if denom > 0 {
		pct := float64(summary.Covered) / float64(denom)
		if pct < 0 {
			pct = 0
		} else if pct > 1 {
			pct = 1
		}
		summary.Pct = &pct
	}
	summary.Reason = classifyCoverageReason(summary.Applicable, summary.NotApplicable, summary.Untested, summary.Partial, summary.Blocked, summary.InFlight, summary.Untested+summary.Partial-inFlightOpen)
	return summary, nil
}

func classifyCoverageReason(applicable, notApplicable, untested, partial, blocked, inFlight, availableUnreserved int) string {
	if applicable == 0 || applicable <= notApplicable {
		return CoverageReasonNoApplicablePairs
	}
	if availableUnreserved > 0 {
		return CoverageReasonGapsAvailable
	}
	if inFlight > 0 || blocked > 0 {
		return CoverageReasonNoUnreservedGaps
	}
	if untested == 0 && partial == 0 && blocked == 0 {
		return CoverageReasonAllCovered
	}
	return CoverageReasonNoUnreservedGaps
}

type coverageTierSpec struct {
	Priority    int
	AssetType   string
	ServiceCond string // optional SQL predicate on a.service_type
}

var coveragePriorityTiers = []coverageTierSpec{
	{Priority: 1, AssetType: "endpoint"},
	{Priority: 2, AssetType: "service", ServiceCond: "COALESCE(a.service_type,'') = 'http'"},
	{Priority: 3, AssetType: "app"},
	{Priority: 4, AssetType: "service", ServiceCond: "COALESCE(a.service_type,'') <> 'http'"},
	{Priority: 5, AssetType: "subdomain"},
	{Priority: 6, AssetType: "ip"},
	{Priority: 7, AssetType: "root_domain"},
}

type scopeBranchMask struct {
	hasCompany    bool
	hasRootDomain bool
	hasSubdomain  bool
	hasNet        bool
	hasICP        bool
	total         int
}

func (s *AssetStore) loadScopeBranchMask(taskID int64) (scopeBranchMask, error) {
	var m scopeBranchMask
	rows, err := s.db.Query(`WITH `+domainCoverageScopeCTE+`
SELECT kind, count(*) FROM context_scope GROUP BY kind`, taskID)
	if err != nil {
		return m, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var cnt int
		if err := rows.Scan(&kind, &cnt); err != nil {
			return m, err
		}
		m.total += cnt
		switch kind {
		case "company":
			m.hasCompany = true
		case "root_domain":
			m.hasRootDomain = true
		case "subdomain":
			m.hasSubdomain = true
		case "ip", "cidr":
			m.hasNet = true
		case "icp":
			m.hasICP = true
		}
	}
	return m, rows.Err()
}

func buildTierAssetsCTE(mask scopeBranchMask, tier coverageTierSpec) string {
	extraCond := fmt.Sprintf("a.type = '%s'", tier.AssetType)
	if tier.ServiceCond != "" {
		extraCond += " AND " + tier.ServiceCond
	}
	var branches []string
	if mask.hasCompany {
		branches = append(branches, `SELECT a.id FROM assets a JOIN context_scope s ON s.kind='company' AND a.company_id = s.company_id WHERE `+extraCond+` AND a.id >= $2`)
	}
	if mask.hasRootDomain {
		branches = append(branches, `SELECT a.id FROM assets a JOIN context_scope s ON s.kind='root_domain' AND a.root_domain = s.domain WHERE `+extraCond+` AND a.id >= $2`)
	}
	if mask.hasSubdomain {
		branches = append(branches, `SELECT a.id FROM assets a JOIN context_scope s ON s.kind='subdomain' AND a.domain = s.domain WHERE `+extraCond+` AND a.id >= $2`)
	}
	if mask.hasNet {
		branches = append(branches, `SELECT a.id FROM assets a JOIN context_scope s ON s.kind IN ('ip','cidr') AND (s.net >>= try_inet(a.ip) OR s.net >>= try_inet(a.domain)) WHERE `+extraCond+` AND a.id >= $2`)
	}
	if mask.hasICP {
		branches = append(branches, `SELECT a.id FROM assets a JOIN context_scope s ON s.kind='icp' AND (lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = s.value OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = s.value) WHERE `+extraCond+` AND a.id >= $2`)
	}
	if len(branches) == 0 {
		return ""
	}
	if len(branches) == 1 {
		return strings.Replace(branches[0], "SELECT a.id", "SELECT DISTINCT a.id", 1)
	}
	return strings.Join(branches, "\n  UNION\n  ")
}

// ListPlannerCoverageGaps returns up to Limit unreserved actionable (untested/partial) pairs
// in deterministic priority order, streaming tier-by-tier so large scopes stop at LIMIT without
// materializing or sorting the full asset x domain cross-product.
func (s *AssetStore) ListPlannerCoverageGaps(taskID int64, f CoverageGapFilter) (*CoverageGapPage, error) {
	if f.Domain != "" && !ValidCoverageDomain(f.Domain) {
		return nil, locale.Errorf("%w: unknown domain %q", ErrCoverageInvalidFilter, f.Domain)
	}
	if f.AssetType != "" && !ValidCoverageAssetType(f.AssetType) {
		return nil, locale.Errorf("%w: unknown asset type %q", ErrCoverageInvalidFilter, f.AssetType)
	}
	cur, err := parseCoverageCursor(f.Cursor)
	if err != nil {
		return nil, err
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultPlannerCoverageGaps
	}
	if limit > MaxPlannerCoverageGaps {
		limit = MaxPlannerCoverageGaps
	}

	summary, err := s.TaskDomainCoverage(taskID)
	if err != nil {
		return nil, err
	}
	page := &CoverageGapPage{
		Enabled:      true,
		Gaps:         []CoverageGap{},
		InFlight:     summary.InFlight,
		RetryBlocked: summary.RetryBlocked,
		Blocked:      summary.Blocked,
		Partial:      summary.Partial,
		Untested:     summary.Untested,
	}

	mask, err := s.loadScopeBranchMask(taskID)
	if err != nil {
		return nil, err
	}
	if mask.total > 0 {
		gaps, hasMore, err := s.streamCoverageGaps(taskID, mask, f.Domain, f.AssetType, "planner", true, cur, limit, 0)
		if err != nil {
			return nil, err
		}
		page.Gaps = gaps
		page.HasMore = hasMore
		if hasMore && len(gaps) > 0 {
			last := gaps[len(gaps)-1]
			page.NextCursor = formatCoverageCursor(last.Priority, last.AssetID, last.Domain)
		}
		if f.IncludeRetryBlocked && summary.RetryBlocked > 0 {
			retryGaps, _, err := s.streamCoverageGaps(taskID, mask, f.Domain, f.AssetType, "retry_blocked", true, nil, limit, 0)
			if err != nil {
				return nil, err
			}
			page.RetryBlockedGaps = retryGaps
		}
	}

	if len(page.Gaps) > 0 {
		page.Reason = CoverageReasonGapsAvailable
	} else if summary.Applicable == 0 || summary.Applicable <= summary.NotApplicable {
		page.Reason = CoverageReasonNoApplicablePairs
	} else if summary.InFlight > 0 || summary.Blocked > 0 {
		page.Reason = CoverageReasonNoUnreservedGaps
	} else if summary.Untested == 0 && summary.Partial == 0 && summary.Blocked == 0 {
		page.Reason = CoverageReasonAllCovered
	} else {
		page.Reason = CoverageReasonNoUnreservedGaps
	}
	return page, nil
}

// ListCoverageGapsUI returns paginated/keyset gaps for the UI and REST API, including
// in-flight reservation metadata unless UnreservedOnly is explicitly set.
func (s *AssetStore) ListCoverageGapsUI(taskID int64, f CoverageGapFilter) (*CoverageGapPage, error) {
	if f.Domain != "" && !ValidCoverageDomain(f.Domain) {
		return nil, locale.Errorf("%w: unknown domain %q", ErrCoverageInvalidFilter, f.Domain)
	}
	if f.AssetType != "" && !ValidCoverageAssetType(f.AssetType) {
		return nil, locale.Errorf("%w: unknown asset type %q", ErrCoverageInvalidFilter, f.AssetType)
	}
	statusMode := strings.TrimSpace(f.Status)
	if statusMode == "" {
		statusMode = CoverageStatusUntested
	}
	switch statusMode {
	case CoverageStatusUntested, CoverageStatusPartial, CoverageStatusBlocked, "retry_blocked", "all_open":
	default:
		return nil, locale.Errorf("%w: unsupported status filter %q", ErrCoverageInvalidFilter, statusMode)
	}
	cur, err := parseCoverageCursor(f.Cursor)
	if err != nil {
		return nil, err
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

	summary, err := s.TaskDomainCoverage(taskID)
	if err != nil {
		return nil, err
	}
	out := &CoverageGapPage{
		Enabled:      true,
		Gaps:         []CoverageGap{},
		Page:         pageNum,
		PageSize:     pageSize,
		InFlight:     summary.InFlight,
		RetryBlocked: summary.RetryBlocked,
		Blocked:      summary.Blocked,
		Partial:      summary.Partial,
		Untested:     summary.Untested,
	}

	total, err := s.countFilteredGaps(taskID, f.Domain, f.AssetType, statusMode, f.UnreservedOnly, summary)
	if err != nil {
		return nil, err
	}
	out.Total = total

	offset := 0
	if cur == nil {
		offset = (pageNum - 1) * pageSize
		if total == 0 || offset >= total {
			out.Reason = classifyCoverageReason(summary.Applicable, summary.NotApplicable, summary.Untested, summary.Partial, summary.Blocked, summary.InFlight, 0)
			return out, nil
		}
	}

	mask, err := s.loadScopeBranchMask(taskID)
	if err != nil {
		return nil, err
	}
	if mask.total > 0 {
		gaps, hasMore, err := s.streamCoverageGaps(taskID, mask, f.Domain, f.AssetType, statusMode, f.UnreservedOnly, cur, pageSize, offset)
		if err != nil {
			return nil, err
		}
		out.Gaps = gaps
		out.HasMore = hasMore
		if hasMore && len(gaps) > 0 {
			last := gaps[len(gaps)-1]
			out.NextCursor = formatCoverageCursor(last.Priority, last.AssetID, last.Domain)
		}
	}

	if len(out.Gaps) > 0 {
		out.Reason = CoverageReasonGapsAvailable
	} else if summary.Applicable == 0 || summary.Applicable <= summary.NotApplicable {
		out.Reason = CoverageReasonNoApplicablePairs
	} else if summary.InFlight > 0 || summary.Blocked > 0 {
		out.Reason = CoverageReasonNoUnreservedGaps
	} else if summary.Untested == 0 && summary.Partial == 0 && summary.Blocked == 0 {
		out.Reason = CoverageReasonAllCovered
	} else {
		out.Reason = CoverageReasonNoUnreservedGaps
	}
	return out, nil
}

func (s *AssetStore) countFilteredGaps(taskID int64, domain, assetType, statusMode string, unreservedOnly bool, summary *DomainCoverageSummary) (int, error) {
	// Fast path: when no asset_type filter and not unreservedOnly, reuse summary counts directly.
	if assetType == "" && !unreservedOnly {
		if domain == "" {
			switch statusMode {
			case CoverageStatusUntested:
				return summary.Untested, nil
			case CoverageStatusPartial:
				return summary.Partial, nil
			case CoverageStatusBlocked:
				return summary.Blocked, nil
			case "retry_blocked":
				return summary.RetryBlocked, nil
			case "all_open":
				return summary.Untested + summary.Partial + summary.Blocked, nil
			}
		} else {
			for _, d := range summary.ByDomain {
				if d.Domain == domain {
					switch statusMode {
					case CoverageStatusUntested:
						return d.Untested, nil
					case CoverageStatusPartial:
						return d.Partial, nil
					case CoverageStatusBlocked:
						return d.Blocked, nil
					case "all_open":
						return d.Untested + d.Partial + d.Blocked, nil
					}
				}
			}
		}
	}

	// Filtered count without full cross-product: bucket counts minus folded claims (and reservations if requested).
	typeFilter := ""
	args := []any{taskID}
	if assetType != "" {
		args = append(args, assetType)
		typeFilter = fmt.Sprintf(" AND a.type = $%d", len(args))
	}

	applicable := 0
	if statusMode == CoverageStatusUntested || statusMode == "all_open" {
		rows, err := s.db.Query(`WITH `+domainCoverageTargetIDsCTE+`
SELECT coverage_asset_bucket(
         a.type, a.service_type, a.service_name, a.url, a.method,
         a.port, a.category, a.technologies, a.auth, a.params, a.extra
       ), count(*)
FROM domain_target_ids t JOIN assets a ON a.id = t.id
WHERE true`+typeFilter+` GROUP BY 1`, args...)
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		for rows.Next() {
			var bucket string
			var cnt int
			if err := rows.Scan(&bucket, &cnt); err != nil {
				return 0, err
			}
			for _, d := range bucketDomains[bucket] {
				if domain == "" || d == domain {
					applicable += cnt
				}
			}
		}
		if err := rows.Err(); err != nil {
			return 0, err
		}
	}

	domCond := ""
	claimArgs := append([]any(nil), args...)
	if domain != "" {
		claimArgs = append(claimArgs, domain)
		domCond = fmt.Sprintf(" AND c.domain = $%d", len(claimArgs))
	}
	var covered, naApproved, partial, blocked, retryBlocked int
	err := s.db.QueryRow(`WITH `+domainCoverageTargetIDsCTE+`,
scoped_claims AS (
  SELECT c.asset_id, c.domain, c.task_id, c.status, c.approved_by, c.approved_at, c.blocked_until
  FROM coverage_claims c
  JOIN context_tasks ctx ON ctx.task_id = c.task_id
  JOIN domain_target_ids t ON t.id = c.asset_id
  JOIN assets a ON a.id = t.id
  WHERE (c.task_id = $1 OR c.status = 'covered')`+typeFilter+domCond+`
    AND c.domain = ANY(coverage_applicable_domains(
          a.type, a.service_type, a.service_name, a.url, a.method,
          a.port, a.category, a.technologies, a.auth, a.params, a.extra
        ))
),
folded AS (
  SELECT asset_id, domain,
         bool_or(status = 'covered') AS is_covered,
         bool_or(task_id = $1 AND status = 'not_applicable' AND approved_by IS NOT NULL AND approved_at IS NOT NULL) AS is_na_approved,
         bool_or(task_id = $1 AND status = 'partial') AS is_partial,
         bool_or(task_id = $1 AND status = 'blocked') AS is_blocked,
         bool_or(task_id = $1 AND status = 'blocked' AND blocked_until <= now()) AS is_retry_blocked
  FROM scoped_claims
  GROUP BY asset_id, domain
)
SELECT
  count(*) FILTER (WHERE is_covered),
  count(*) FILTER (WHERE NOT is_covered AND is_na_approved),
  count(*) FILTER (WHERE NOT is_covered AND NOT is_na_approved AND is_partial),
  count(*) FILTER (WHERE NOT is_covered AND NOT is_na_approved AND NOT is_partial AND is_blocked),
  count(*) FILTER (WHERE NOT is_covered AND NOT is_na_approved AND NOT is_partial AND is_retry_blocked)
FROM folded`, claimArgs...).Scan(&covered, &naApproved, &partial, &blocked, &retryBlocked)
	if err != nil {
		return 0, err
	}

	untested := applicable - covered - naApproved - partial - blocked
	if untested < 0 {
		untested = 0
	}
	var count int
	switch statusMode {
	case CoverageStatusUntested:
		count = untested
	case CoverageStatusPartial:
		count = partial
	case CoverageStatusBlocked:
		count = blocked
	case "retry_blocked":
		count = retryBlocked
	case "all_open":
		count = untested + partial + blocked
	}

	if unreservedOnly && count > 0 {
		resArgs := append([]any(nil), args...)
		resDomCond := ""
		if domain != "" {
			resArgs = append(resArgs, domain)
			resDomCond = fmt.Sprintf(" AND r.domain = $%d", len(resArgs))
		}
		var reserved int
		resStatusCond := ""
		switch statusMode {
		case CoverageStatusUntested:
			resStatusCond = `AND NOT EXISTS (SELECT 1 FROM coverage_claims lc WHERE lc.task_id=$1 AND lc.asset_id=r.asset_id AND lc.domain=r.domain AND lc.status IN ('partial','blocked'))`
		case CoverageStatusPartial:
			resStatusCond = `AND EXISTS (SELECT 1 FROM coverage_claims lc WHERE lc.task_id=$1 AND lc.asset_id=r.asset_id AND lc.domain=r.domain AND lc.status = 'partial')`
		case CoverageStatusBlocked:
			resStatusCond = `AND EXISTS (SELECT 1 FROM coverage_claims lc WHERE lc.task_id=$1 AND lc.asset_id=r.asset_id AND lc.domain=r.domain AND lc.status = 'blocked')`
		case "retry_blocked":
			resStatusCond = `AND EXISTS (SELECT 1 FROM coverage_claims lc WHERE lc.task_id=$1 AND lc.asset_id=r.asset_id AND lc.domain=r.domain AND lc.status = 'blocked' AND lc.blocked_until <= now())`
		}
		err = s.db.QueryRow(`WITH `+domainCoverageTargetIDsCTE+`
SELECT count(*)
FROM coverage_reservations r
JOIN exploration_nodes n ON n.id = r.intent_id AND n.kind='intent' AND n.state IN ('open','running','paused')
JOIN domain_target_ids t ON t.id = r.asset_id
JOIN assets a ON a.id = t.id
WHERE r.task_id = $1 AND r.expires_at > now()`+typeFilter+resDomCond+`
  AND r.domain = ANY(coverage_applicable_domains(
        a.type, a.service_type, a.service_name, a.url, a.method,
        a.port, a.category, a.technologies, a.auth, a.params, a.extra
      ))
  AND NOT EXISTS (SELECT 1 FROM coverage_claims c JOIN context_tasks ctx ON ctx.task_id=c.task_id WHERE c.asset_id=r.asset_id AND c.domain=r.domain AND c.status='covered')
  AND NOT EXISTS (SELECT 1 FROM coverage_claims c WHERE c.task_id=$1 AND c.asset_id=r.asset_id AND c.domain=r.domain AND c.status='not_applicable' AND c.approved_by IS NOT NULL AND c.approved_at IS NOT NULL)
  `+resStatusCond, resArgs...).Scan(&reserved)
		if err != nil {
			return 0, err
		}
		count -= reserved
		if count < 0 {
			count = 0
		}
	}
	return count, nil
}

// streamCoverageGaps walks priority tiers in order and pulls only as many rows as needed
// for (offset + limit + 1), avoiding full cross-product materialization and sorting.
func (s *AssetStore) streamCoverageGaps(
	taskID int64,
	mask scopeBranchMask,
	domainFilter, assetTypeFilter, statusMode string,
	unreservedOnly bool,
	cursor *coverageCursor,
	limit, offset int,
) ([]CoverageGap, bool, error) {
	want := limit + 1
	remainingSkip := offset
	out := make([]CoverageGap, 0, limit)
	hasMore := false

	// Fast claim-table-driven path for partial / blocked / retry_blocked (only claimed rows exist).
	if statusMode == CoverageStatusPartial || statusMode == CoverageStatusBlocked || statusMode == "retry_blocked" {
		return s.streamClaimBackedGaps(taskID, domainFilter, assetTypeFilter, statusMode, unreservedOnly, cursor, limit, offset)
	}

	for _, tier := range coveragePriorityTiers {
		if assetTypeFilter != "" && tier.AssetType != assetTypeFilter {
			continue
		}
		if cursor != nil && tier.Priority < cursor.Priority {
			continue
		}
		tierUnion := buildTierAssetsCTE(mask, tier)
		if tierUnion == "" {
			continue
		}
		minAssetID := int64(0)
		cursorAssetID := int64(0)
		cursorDomain := ""
		if cursor != nil && tier.Priority == cursor.Priority {
			minAssetID = cursor.AssetID
			cursorAssetID = cursor.AssetID
			cursorDomain = cursor.Domain
		}

		// Stream bounded asset chunks in deterministic a.id ASC order so PostgreSQL
		// never materializes or disk-sorts the full 70k+ asset x domain cross-product.
		chunkMinID := minAssetID
		for !hasMore {
			need := remainingSkip + want - len(out)
			assetBatch := need * 2
			if assetBatch < 64 {
				assetBatch = 64
			}
			if assetBatch > 512 {
				assetBatch = 512
			}
			args := []any{taskID, chunkMinID, cursorAssetID, cursorDomain, need, assetBatch}
			domCond := ""
			if domainFilter != "" {
				args = append(args, domainFilter)
				domCond = fmt.Sprintf(" AND dom.key = $%d", len(args))
			}

			statusFilter := ""
			switch statusMode {
			case "planner":
				statusFilter = `AND (lc.status IS NULL OR lc.status = 'partial' OR (lc.status = 'not_applicable' AND (lc.approved_by IS NULL OR lc.approved_at IS NULL)))`
			case CoverageStatusUntested:
				statusFilter = `AND (lc.status IS NULL OR (lc.status = 'not_applicable' AND (lc.approved_by IS NULL OR lc.approved_at IS NULL)))`
			case "all_open":
				statusFilter = `AND (lc.status IS NULL OR lc.status IN ('partial','blocked') OR (lc.status = 'not_applicable' AND (lc.approved_by IS NULL OR lc.approved_at IS NULL)))`
			}

			resFilter := ""
			if unreservedOnly {
				resFilter = `AND res.intent_id IS NULL`
			}

			q := `WITH ` + domainCoverageScopeCTE + `,
tier_ids AS (
  ` + tierUnion + `
),
ordered_assets AS MATERIALIZED (
  SELECT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label,
         a.service_type, a.service_name, a.url, a.method, a.port, a.category,
         a.technologies, a.auth, a.params, a.extra
  FROM tier_ids tid
  JOIN assets a ON a.id = tid.id
  ORDER BY a.id ASC
  LIMIT $6
),
chunk_stats AS (
  SELECT count(*) AS asset_count, COALESCE(max(id), 0) AS max_asset_id FROM ordered_assets
),
matched AS (
  SELECT a.id, a.type, a.label, dom.key,
         COALESCE(
           CASE
             WHEN lc.status = 'not_applicable' AND (lc.approved_by IS NULL OR lc.approved_at IS NULL) THEN 'untested'
             ELSE lc.status
           END,
           'untested'
         ) AS effective_status,
         (lc.status = 'not_applicable' AND (lc.approved_by IS NULL OR lc.approved_at IS NULL)) AS pending_na,
         CASE WHEN lc.status = 'not_applicable' AND (lc.approved_by IS NULL OR lc.approved_at IS NULL) THEN lc.id ELSE NULL END AS pending_na_claim_id,
         CASE WHEN lc.status = 'not_applicable' AND (lc.approved_by IS NULL OR lc.approved_at IS NULL) THEN lc.evidence_node_id ELSE NULL END AS pending_na_evidence_node_id,
         COALESCE(lc.reason, '') AS reason,
         lc.blocked_until,
         res.intent_id,
         COALESCE(res.intent_summary, '') AS intent_summary,
         COALESCE(res.intent_state, '') AS intent_state
  FROM ordered_assets a
  CROSS JOIN LATERAL unnest(coverage_applicable_domains(
    a.type, a.service_type, a.service_name, a.url, a.method,
    a.port, a.category, a.technologies, a.auth, a.params, a.extra
  )) AS dom(key)
  LEFT JOIN coverage_claims lc
    ON lc.task_id = $1 AND lc.asset_id = a.id AND lc.domain = dom.key
  LEFT JOIN LATERAL (
    SELECT r.intent_id, COALESCE(n.payload->>'summary', '') AS intent_summary, n.state AS intent_state
    FROM coverage_reservations r
    JOIN exploration_nodes n ON n.id = r.intent_id AND n.kind = 'intent' AND n.state IN ('open','running','paused')
    WHERE r.task_id = $1 AND r.asset_id = a.id AND r.domain = dom.key AND r.expires_at > now()
    LIMIT 1
  ) res ON true
  WHERE ($3 = 0 OR a.id > $3 OR (a.id = $3 AND dom.key > $4))` + domCond + `
    AND NOT EXISTS (
      SELECT 1 FROM coverage_claims cc
      JOIN context_tasks ctx ON ctx.task_id = cc.task_id
      WHERE cc.asset_id = a.id AND cc.domain = dom.key AND cc.status = 'covered'
    )
    ` + statusFilter + `
    ` + resFilter + `
  ORDER BY a.id ASC, dom.key ASC
  LIMIT $5
)
SELECT cs.asset_count, cs.max_asset_id,
       m.id, m.type, m.label, m.key, m.effective_status, m.pending_na,
       m.pending_na_claim_id, m.pending_na_evidence_node_id, m.reason,
       m.blocked_until, m.intent_id, m.intent_summary, m.intent_state
FROM chunk_stats cs
LEFT JOIN matched m ON true
ORDER BY m.id ASC NULLS LAST, m.key ASC NULLS LAST`

			rows, err := s.db.Query(q, args...)
			if err != nil {
				return nil, false, err
			}
			var chunkCount int
			var chunkMaxID int64
			for rows.Next() {
				var (
					assetID          sql.NullInt64
					assetType        sql.NullString
					assetLabel       sql.NullString
					domKey           sql.NullString
					effStatus        sql.NullString
					pendingNA        sql.NullBool
					pendingNAClaimID sql.NullInt64
					pendingNAEvID    sql.NullInt64
					reason           sql.NullString
					blockedUntil     sql.NullTime
					intentID         sql.NullInt64
					intentSummary    sql.NullString
					intentState      sql.NullString
				)
				if err := rows.Scan(
					&chunkCount, &chunkMaxID,
					&assetID, &assetType, &assetLabel, &domKey,
					&effStatus, &pendingNA, &pendingNAClaimID, &pendingNAEvID, &reason, &blockedUntil,
					&intentID, &intentSummary, &intentState,
				); err != nil {
					rows.Close()
					return nil, false, err
				}
				if !assetID.Valid {
					continue
				}
				g := CoverageGap{
					AssetID:               assetID.Int64,
					Type:                  assetType.String,
					Label:                 assetLabel.String,
					Domain:                domKey.String,
					Status:                effStatus.String,
					Priority:              tier.Priority,
					PendingNAApproval:     pendingNA.Valid && pendingNA.Bool,
					Reason:                reason.String,
					ReservedIntentSummary: intentSummary.String,
					ReservedIntentState:   intentState.String,
				}
				if pendingNAClaimID.Valid {
					id := pendingNAClaimID.Int64
					g.PendingNAClaimID = &id
				}
				if pendingNAEvID.Valid {
					id := pendingNAEvID.Int64
					g.PendingNAEvidenceNodeID = &id
				}
				if blockedUntil.Valid {
					bt := blockedUntil.Time
					g.BlockedUntil = &bt
					g.RetryAfter = &bt
				}
				if intentID.Valid {
					id := intentID.Int64
					g.InFlight = true
					g.Reserved = true
					g.ReservedIntentID = &id
				}
				if remainingSkip > 0 {
					remainingSkip--
					continue
				}
				if len(out) < limit {
					out = append(out, g)
				} else {
					hasMore = true
					break
				}
			}
			rowsErr := rows.Err()
			rows.Close()
			if rowsErr != nil {
				return nil, false, rowsErr
			}
			if chunkCount < assetBatch || chunkMaxID == 0 {
				break
			}
			chunkMinID = chunkMaxID + 1
		}
		if hasMore {
			break
		}
	}

	return out, hasMore, nil
}

func (s *AssetStore) streamClaimBackedGaps(
	taskID int64,
	domainFilter, assetTypeFilter, statusMode string,
	unreservedOnly bool,
	cursor *coverageCursor,
	limit, offset int,
) ([]CoverageGap, bool, error) {
	args := []any{taskID}
	conds := []string{
		`c.task_id = $1`,
		`NOT EXISTS (SELECT 1 FROM coverage_claims cc JOIN context_tasks ctx ON ctx.task_id = cc.task_id WHERE cc.asset_id = c.asset_id AND cc.domain = c.domain AND cc.status = 'covered')`,
	}
	switch statusMode {
	case CoverageStatusPartial:
		conds = append(conds, `c.status = 'partial'`)
	case CoverageStatusBlocked:
		conds = append(conds, `c.status = 'blocked'`)
	case "retry_blocked":
		conds = append(conds, `c.status = 'blocked' AND c.blocked_until <= now()`)
	}
	if domainFilter != "" {
		args = append(args, domainFilter)
		conds = append(conds, fmt.Sprintf("c.domain = $%d", len(args)))
	}
	if assetTypeFilter != "" {
		args = append(args, assetTypeFilter)
		conds = append(conds, fmt.Sprintf("a.type = $%d", len(args)))
	}
	if unreservedOnly {
		conds = append(conds, `res.intent_id IS NULL`)
	}
	if cursor != nil {
		args = append(args, cursor.Priority, cursor.AssetID, cursor.Domain)
		pIdx := len(args) - 2
		conds = append(conds, fmt.Sprintf("(coverage_asset_priority(a.type, a.service_type), a.id, c.domain) > ($%d, $%d, $%d)", pIdx, pIdx+1, pIdx+2))
	}
	args = append(args, limit+1, offset)
	limIdx, offIdx := len(args)-1, len(args)

	q := `WITH ` + domainCoverageTargetIDsCTE + `
SELECT a.id, a.type,
       COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label,
       c.domain, c.status, COALESCE(c.reason, ''), c.blocked_until,
       coverage_asset_priority(a.type, a.service_type) AS prio,
       res.intent_id, COALESCE(res.intent_summary, ''), COALESCE(res.intent_state, '')
FROM coverage_claims c
JOIN domain_target_ids t ON t.id = c.asset_id
JOIN assets a ON a.id = t.id
LEFT JOIN LATERAL (
  SELECT r.intent_id, COALESCE(n.payload->>'summary', '') AS intent_summary, n.state AS intent_state
  FROM coverage_reservations r
  JOIN exploration_nodes n ON n.id = r.intent_id AND n.kind = 'intent' AND n.state IN ('open','running','paused')
  WHERE r.task_id = $1 AND r.asset_id = c.asset_id AND r.domain = c.domain AND r.expires_at > now()
  LIMIT 1
) res ON true
WHERE ` + strings.Join(conds, " AND ") + `
  AND c.domain = ANY(coverage_applicable_domains(
        a.type, a.service_type, a.service_name, a.url, a.method,
        a.port, a.category, a.technologies, a.auth, a.params, a.extra
      ))
ORDER BY prio ASC, a.id ASC, c.domain ASC
LIMIT $` + strconv.Itoa(limIdx) + ` OFFSET $` + strconv.Itoa(offIdx)

	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := make([]CoverageGap, 0, limit)
	hasMore := false
	for rows.Next() {
		var g CoverageGap
		var blockedUntil sql.NullTime
		var intentID sql.NullInt64
		if err := rows.Scan(
			&g.AssetID, &g.Type, &g.Label, &g.Domain, &g.Status, &g.Reason, &blockedUntil,
			&g.Priority, &intentID, &g.ReservedIntentSummary, &g.ReservedIntentState,
		); err != nil {
			return nil, false, err
		}
		if blockedUntil.Valid {
			bt := blockedUntil.Time
			g.BlockedUntil = &bt
			g.RetryAfter = &bt
		}
		if intentID.Valid {
			id := intentID.Int64
			g.InFlight = true
			g.Reserved = true
			g.ReservedIntentID = &id
		}
		if len(out) < limit {
			out = append(out, g)
		} else {
			hasMore = true
			break
		}
	}
	return out, hasMore, rows.Err()
}

// ListCoverageClaims returns paginated read-only claims across the current task and
// direct source tasks (only covered claims are visible from source tasks).
func (s *AssetStore) ListCoverageClaims(taskID int64, f CoverageClaimFilter) (*CoverageClaimPage, error) {
	if f.Domain != "" && !ValidCoverageDomain(f.Domain) {
		return nil, locale.Errorf("%w: unknown domain %q", ErrCoverageInvalidFilter, f.Domain)
	}
	if f.Status != "" && !ValidCoverageStatus(f.Status) {
		return nil, locale.Errorf("%w: unknown status %q", ErrCoverageInvalidFilter, f.Status)
	}
	if f.ApprovalState != "" && f.ApprovalState != CoverageApprovalApproved && f.ApprovalState != CoverageApprovalPending && f.ApprovalState != CoverageApprovalNotRequired {
		return nil, locale.Errorf("%w: unknown approval_state %q", ErrCoverageInvalidFilter, f.ApprovalState)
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

	args := []any{taskID}
	conds := []string{`(c.task_id = $1 OR c.status = 'covered')`}
	if f.Domain != "" {
		args = append(args, f.Domain)
		conds = append(conds, fmt.Sprintf("c.domain = $%d", len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		conds = append(conds, fmt.Sprintf("c.status = $%d", len(args)))
	}
	if f.AssetID > 0 {
		args = append(args, f.AssetID)
		conds = append(conds, fmt.Sprintf("c.asset_id = $%d", len(args)))
	}
	switch f.ApprovalState {
	case CoverageApprovalApproved:
		conds = append(conds, `c.status = 'not_applicable' AND c.approved_by IS NOT NULL AND c.approved_at IS NOT NULL`)
	case CoverageApprovalPending:
		conds = append(conds, `c.status = 'not_applicable' AND (c.approved_by IS NULL OR c.approved_at IS NULL)`)
	case CoverageApprovalNotRequired:
		conds = append(conds, `c.status <> 'not_applicable'`)
	}
	whereClause := strings.Join(conds, " AND ")

	var total int
	err := s.db.QueryRow(`WITH `+domainCoverageTargetIDsCTE+`
SELECT count(*)
FROM coverage_claims c
JOIN context_tasks ctx ON ctx.task_id = c.task_id
JOIN domain_target_ids t ON t.id = c.asset_id
WHERE `+whereClause, args...).Scan(&total)
	if err != nil {
		return nil, err
	}

	out := &CoverageClaimPage{
		Enabled:  true,
		Claims:   []CoverageClaimRecord{},
		Total:    total,
		Page:     pageNum,
		PageSize: pageSize,
	}
	offset := (pageNum - 1) * pageSize
	if total == 0 || offset >= total {
		return out, nil
	}

	pageArgs := append(append([]any(nil), args...), pageSize, offset)
	limIdx, offIdx := len(args)+1, len(args)+2
	rows, err := s.db.Query(`WITH `+domainCoverageTargetIDsCTE+`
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
JOIN context_tasks ctx ON ctx.task_id = c.task_id
JOIN domain_target_ids t ON t.id = c.asset_id
JOIN assets a ON a.id = t.id
LEFT JOIN exploration_nodes ev ON ev.id = c.evidence_node_id
LEFT JOIN exploration_nodes it ON it.id = c.intent_id
WHERE `+whereClause+`
ORDER BY (c.task_id = $1) DESC, c.updated_at DESC, c.id DESC
LIMIT $`+strconv.Itoa(limIdx)+` OFFSET $`+strconv.Itoa(offIdx), pageArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var rec CoverageClaimRecord
		var evID, intentID sql.NullInt64
		var approvedAt, lastAttemptAt, blockedUntil sql.NullTime
		var historyRaw []byte
		if err := rows.Scan(
			&rec.ID, &rec.TaskID, &rec.AssetID, &rec.AssetType, &rec.AssetLabel,
			&rec.Domain, &rec.Status, &rec.Outcome,
			&evID, &rec.EvidenceKind, &rec.EvidenceSummary, &rec.EvidenceText, &rec.EvidenceConfidence,
			&intentID, &rec.IntentSummary,
			&rec.Method, &rec.Reason, &rec.ApprovedBy, &approvedAt,
			&rec.AttemptCount, &lastAttemptAt, &blockedUntil,
			&rec.Source, &rec.CreatedBy, &historyRaw, &rec.CreatedAt, &rec.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if rec.TaskID != taskID {
			rec.Inherited = true
			src := rec.TaskID
			rec.SourceTaskID = &src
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
		out.Claims = append(out.Claims, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out.HasMore = offset+len(out.Claims) < total
	return out, nil
}
