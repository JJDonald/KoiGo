package store

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	DBPurposeTrialMigration = "trial_migration"
	MigrateToolVersion      = "koigo-migrate-v1"
	MigrateAuditCallerID    = "koigo-migrate"

	IdentityKindTelegramUID       = "tg_uid"
	IdentityKindTelegramGroup     = "tg_group"
	IdentityKindUsernamePending   = "tg_username_pending"
	PermissionAdmin               = "admin"
	PermissionUse                 = "use"
	PermissionFullIP              = "full_ip"
	PermissionInviteGroup         = "invite_group"
	PrivateRuleStatusActive       = "active"
	PrivateRuleStatusQuarantined  = "quarantined"
	PrivateRuleStatusDisabled     = "disabled"
	StaticReservationRuleTemplate = "rule_template"
)

var (
	ErrTargetSameAsSource       = errors.New("store: migration target must not be the same path as source config")
	ErrTargetNotRegularFile     = errors.New("store: migration target path must be a regular file (not directory or symlink)")
	ErrTargetPermissionsInvalid = errors.New("store: migration target or directory permissions are too permissive")
	ErrTargetNotTrialDB         = errors.New("store: existing target file is not a recognized KoiGo trial migration database")
	ErrTargetForeignDB          = errors.New("store: existing SQLite target belongs to another application")
	ErrTargetExistingNonTrialDB = errors.New("store: existing KoiGo database is not an isolated trial migration target")
	ErrTargetKeyMismatch        = errors.New("store: provided data or index keys do not match target database key checks")
	ErrTargetDifferentPlan      = errors.New("store: target trial database already contains a different migration batch")
	ErrTargetInconsistentState  = errors.New("store: target trial database has business rows without a migration run record")
)

var sqliteHeaderMagic = []byte("SQLite format 3\x00")

// IdentityProfile is the structured identity material encrypted inside identities.profile_enc.
// Numeric IDs are stored as lossless decimal strings.
type IdentityProfile struct {
	Kind        string `json:"kind"`
	TelegramUID string `json:"telegram_uid,omitempty"`
	ChatID      string `json:"chat_id,omitempty"`
	Username    string `json:"username,omitempty"`
}

// PrivateRuleRuntime stores structured, explicitly configured rule-level runtime overrides
// inside private_rules.payload_enc without retaining raw legacy YAML text.
type PrivateRuleRuntime struct {
	PingURL         *string  `json:"ping_url,omitempty"`
	DownloadURL     *string  `json:"download_url,omitempty"`
	SpeedFiles      []string `json:"speed_files,omitempty"`
	SpeedNodes      *int64   `json:"speed_nodes,omitempty"`
	SpeedThreads    *int64   `json:"speed_threads,omitempty"`
	Duration        *int64   `json:"duration,omitempty"`
	Sort            *string  `json:"sort,omitempty"`
	IncludeFilter   *string  `json:"include_filter,omitempty"`
	ExcludeFilter   *string  `json:"exclude_filter,omitempty"`
	Output          *string  `json:"output,omitempty"`
	Realtime        *bool    `json:"realtime,omitempty"`
	DisableSubCvt   *bool    `json:"disable_subconverter,omitempty"`
	ProtectContent  *bool    `json:"protect_content,omitempty"`
	EnableDNSInject *bool    `json:"enable_dns_inject,omitempty"`
	DNSServers      []string `json:"dns_servers,omitempty"`
	STUNURL         *string  `json:"stun_url,omitempty"`
	PingAverageOver *int64   `json:"ping_average_over,omitempty"`
	TaskRetry       *int64   `json:"task_retry,omitempty"`
	TaskTimeout     *int64   `json:"task_timeout,omitempty"`
	UseClashPing    *bool    `json:"use_clash_ping,omitempty"`
	Entrance        *string  `json:"entrance,omitempty"`
	EntranceBool    *bool    `json:"entrance_bool,omitempty"`
	IPStack         *string  `json:"ipstack,omitempty"`
	IPStackBool     *bool    `json:"ipstack_bool,omitempty"`
}

// PrivateRulePayload is the structured private subscription rule encrypted inside private_rules.payload_enc.
type PrivateRulePayload struct {
	Name          string              `json:"name"`
	URL           string              `json:"url"`
	Scripts       []string            `json:"scripts,omitempty"`
	SlaveIDs      []string            `json:"slave_ids,omitempty"`
	Runtime       *PrivateRuleRuntime `json:"runtime,omitempty"`
	ShareApproved bool                `json:"share_approved"`
	SourceIndex   int                 `json:"source_index"`
}

// TrialGrantInput specifies one permission grant to persist for a migrated identity.
type TrialGrantInput struct {
	Permission string
	Enabled    bool
	Source     string
	ReasonCode string
}

// TrialIdentityInput specifies one deduplicated identity and its grants in a trial migration batch.
type TrialIdentityInput struct {
	Key         string // in-memory correlation key only; never persisted
	Kind        string
	LookupValue string // canonical value fed into IndexHMAC; never persisted in plaintext
	Profile     IdentityProfile
	Source      string
	Grants      []TrialGrantInput
}

// TrialPrivateRuleInput specifies one private subscription rule in a trial migration batch.
type TrialPrivateRuleInput struct {
	OwnerKey         string // in-memory correlation key matching TrialIdentityInput.Key
	ExactName        string // exact case-sensitive rule name; only HMAC & encrypted payload persisted
	Status           string // active | quarantined
	QuarantineReason string
	Payload          PrivateRulePayload
}

// TrialStaticTemplateInput reserves a static template rule's exact case-sensitive name HMAC
// for collision detection without inserting static templates into private_rules.
type TrialStaticTemplateInput struct {
	ExactName string
	SourceRef string
}

// TrialMigrationBatch carries all prepared, validated dynamic objects for a single atomic trial apply.
type TrialMigrationBatch struct {
	PlanID          string
	PolicyVersion   string
	SourceSHA256    string
	CountsJSON      string
	BuildReceipt    func(runID string, appliedAt time.Time, auditOps int) (string, error)
	Identities      []TrialIdentityInput
	PrivateRules    []TrialPrivateRuleInput
	StaticTemplates []TrialStaticTemplateInput
	Now             time.Time

	// Internal test hooks (never exposed via CLI flags).
	BeforeCommitHook       func(tx *sql.Tx) error
	CommitHook             func(tx *sql.Tx) error
	AfterCommitBeforeClose func(dbPath string) error
}

// TrialApplyResult is returned by ApplyTrialMigration after atomic commit or safe replay.
type TrialApplyResult struct {
	Replayed    bool
	RunID       string
	ReceiptJSON string
}

// StoredMigrationRun represents one committed row in migration_runs.
type StoredMigrationRun struct {
	ID             string
	PlanID         string
	PolicyVersion  string
	SchemaVersion  int
	FormatVersion  int
	DataKeyID      string
	IndexKeyID     string
	KeyCheckDigest string
	SourceSHA256   string
	CountsJSON     string
	ReceiptJSON    string
	CreatedAtMs    int64
}

// StoredIdentity represents one row in identities (profile remains encrypted until authorized decryption).
type StoredIdentity struct {
	ID               string
	Kind             string
	LookupHMAC       string
	OwnerNamespaceID string
	Revision         int64
	ProfileEnc       string
	Source           string
	MigrationRunID   string
	CreatedAtMs      int64
	UpdatedAtMs      int64
}

// StoredGrant represents one row in grants.
type StoredGrant struct {
	IdentityID     string
	Permission     string
	Enabled        bool
	Source         string
	ExpiresAtMs    *int64
	Revision       int64
	MigrationRunID string
	CreatedAtMs    int64
	UpdatedAtMs    int64
}

// StoredPrivateRule represents one row in private_rules (payload remains encrypted until authorized decryption).
type StoredPrivateRule struct {
	ID               string
	OwnerIdentityID  string
	NameHMAC         string
	NameFoldHMAC     string
	Status           string
	QuarantineReason string
	PayloadEnc       string
	MigrationRunID   string
	CreatedAtMs      int64
	UpdatedAtMs      int64
}

// CanonicalTargetPath resolves a target path strictly read-only (never creating files or directories),
// evaluating symlinks on the deepest existing ancestor so plan and apply compute identical canonical paths
// before and after target creation.
func CanonicalTargetPath(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", errors.New("store: target path is empty")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("store: resolve absolute path: %w", err)
	}
	abs = filepath.Clean(abs)

	// Walk upward until an existing ancestor is found, then evaluate symlinks on that ancestor.
	var tail []string
	cur := abs
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				// If symlink target itself does not exist, keep cleaned abs path.
				return abs, nil
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// CheckTargetDistinctFromSource verifies strictly read-only that targetPath is not the same path
// (or auxiliary lock/wal/shm file) as configPath, and is not an existing directory or symlink.
func CheckTargetDistinctFromSource(configPath, targetPath string) error {
	canonTarget, err := CanonicalTargetPath(targetPath)
	if err != nil {
		return err
	}
	if strings.TrimSpace(configPath) != "" {
		canonCfg, cfgErr := CanonicalTargetPath(configPath)
		if cfgErr == nil {
			if pathsEqual(canonCfg, canonTarget) ||
				pathsEqual(canonCfg, canonTarget+".lock") ||
				pathsEqual(canonCfg, canonTarget+"-wal") ||
				pathsEqual(canonCfg, canonTarget+"-shm") ||
				pathsEqual(canonTarget, canonCfg+".lock") ||
				pathsEqual(canonTarget, canonCfg+"-wal") ||
				pathsEqual(canonTarget, canonCfg+"-shm") {
				return ErrTargetSameAsSource
			}
			if stCfg, err1 := os.Stat(configPath); err1 == nil {
				if stTgt, err2 := os.Lstat(targetPath); err2 == nil {
					if os.SameFile(stCfg, stTgt) {
						return ErrTargetSameAsSource
					}
				}
			}
		}
	}

	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(absTarget); err == nil {
		if info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return ErrTargetNotRegularFile
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("store: stat target path: %w", err)
	}
	return nil
}

func pathsEqual(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

type existingTargetKind int

const (
	targetStateEmptyTrial existingTargetKind = iota + 1
	targetStateReplay
)

type existingTargetInspection struct {
	state       existingTargetKind
	runID       string
	receiptJSON string
}

func sqliteURIPath(absPath string) string {
	s := filepath.ToSlash(absPath)
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "?", "%3F")
	s = strings.ReplaceAll(s, "#", "%23")
	return s
}

func inspectExistingTrialTargetRO(ctx context.Context, absTarget string, keys *CryptoKeyRing, expectedPlanID string) (existingTargetInspection, error) {
	// 1. Validate SQLite 3 file magic strictly read-only before opening SQLite.
	f, err := os.Open(absTarget)
	if err != nil {
		return existingTargetInspection{}, fmt.Errorf("open existing target read-only: %w", err)
	}
	var hdr [16]byte
	n, readErr := io.ReadFull(f, hdr[:])
	_ = f.Close()
	if readErr != nil || n < len(sqliteHeaderMagic) || !bytes.Equal(hdr[:], sqliteHeaderMagic) {
		return existingTargetInspection{}, ErrTargetNotTrialDB
	}

	// 2. Open SQLite strictly read-only. When no -wal file exists, immutable=1 guarantees zero
	// filesystem writes or auxiliary -shm/-wal file creation.
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(2000)", sqliteURIPath(absTarget))
	if _, walErr := os.Lstat(absTarget + "-wal"); os.IsNotExist(walErr) {
		dsn = fmt.Sprintf("file:%s?mode=ro&immutable=1&_pragma=query_only(1)", sqliteURIPath(absTarget))
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return existingTargetInspection{}, fmt.Errorf("open existing target sqlite ro: %w", err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)

	// 3. Verify schema_migrations table exists.
	var hasSchemaTbl int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`,
	).Scan(&hasSchemaTbl); err != nil {
		return existingTargetInspection{}, ErrTargetNotTrialDB
	}
	if hasSchemaTbl == 0 {
		return existingTargetInspection{}, ErrTargetForeignDB
	}

	var maxVer int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&maxVer); err != nil {
		return existingTargetInspection{}, ErrTargetForeignDB
	}
	if maxVer > CurrentSchemaVersion {
		return existingTargetInspection{}, fmt.Errorf("%w: db=%d supported=%d", ErrSchemaVersionTooNew, maxVer, CurrentSchemaVersion)
	}
	if maxVer < 3 {
		return existingTargetInspection{}, ErrTargetExistingNonTrialDB
	}

	// 4. Verify db_metadata exists and explicitly identifies this DB as a trial_migration target.
	var hasMetaTbl int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='db_metadata'`,
	).Scan(&hasMetaTbl); err != nil || hasMetaTbl == 0 {
		return existingTargetInspection{}, ErrTargetExistingNonTrialDB
	}

	meta := make(map[string]string, 8)
	rows, err := db.QueryContext(ctx, `SELECT key, value FROM db_metadata`)
	if err != nil {
		return existingTargetInspection{}, ErrTargetExistingNonTrialDB
	}
	for rows.Next() {
		var k, v string
		if sErr := rows.Scan(&k, &v); sErr != nil {
			_ = rows.Close()
			return existingTargetInspection{}, sErr
		}
		meta[k] = v
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return existingTargetInspection{}, err
	}

	if meta["purpose"] != DBPurposeTrialMigration {
		return existingTargetInspection{}, ErrTargetExistingNonTrialDB
	}
	if !keys.MatchesKeyChecks(meta["data_key_id"], meta["index_key_id"], meta["data_key_check"], meta["index_key_check"]) {
		return existingTargetInspection{}, ErrTargetKeyMismatch
	}

	// 5. Inspect migration_runs to decide between safe same-plan replay, empty-trial resume, or rejection.
	var runCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM migration_runs`).Scan(&runCount); err != nil {
		return existingTargetInspection{}, ErrTargetInconsistentState
	}
	switch runCount {
	case 0:
		// Confirm this is genuinely an empty initialized trial DB (zero partial business rows).
		for _, tbl := range []string{"identities", "grants", "private_rules", "static_name_reservations", "grant_operations", "tasks", "units"} {
			var cnt int
			if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+tbl).Scan(&cnt); err != nil {
				return existingTargetInspection{}, ErrTargetInconsistentState
			}
			if cnt > 0 {
				return existingTargetInspection{}, ErrTargetInconsistentState
			}
		}
		return existingTargetInspection{state: targetStateEmptyTrial}, nil
	case 1:
		var runID, planID, dataKID, indexKID, keyCheck, receiptJSON string
		if err := db.QueryRowContext(ctx,
			`SELECT id, plan_id, data_key_id, index_key_id, key_check_digest, receipt_json FROM migration_runs LIMIT 1`,
		).Scan(&runID, &planID, &dataKID, &indexKID, &keyCheck, &receiptJSON); err != nil {
			return existingTargetInspection{}, ErrTargetInconsistentState
		}
		if subtle.ConstantTimeCompare([]byte(dataKID), []byte(keys.DataKeyID())) != 1 ||
			subtle.ConstantTimeCompare([]byte(indexKID), []byte(keys.IndexKeyID())) != 1 ||
			subtle.ConstantTimeCompare([]byte(keyCheck), []byte(keys.CombinedKeyCheck())) != 1 {
			return existingTargetInspection{}, ErrTargetKeyMismatch
		}
		if subtle.ConstantTimeCompare([]byte(planID), []byte(expectedPlanID)) != 1 {
			return existingTargetInspection{}, ErrTargetDifferentPlan
		}
		return existingTargetInspection{
			state:       targetStateReplay,
			runID:       runID,
			receiptJSON: receiptJSON,
		}, nil
	default:
		return existingTargetInspection{}, ErrTargetDifferentPlan
	}
}

type preparedIdentityRow struct {
	id               string
	kind             string
	lookupHMAC       string
	ownerNamespaceID string
	profileEnc       string
	source           string
	grants           []TrialGrantInput
}

type preparedRuleRow struct {
	id               string
	ownerIdentityID  string
	nameHMAC         string
	nameFoldHMAC     string
	status           string
	quarantineReason string
	payloadEnc       string
}

type preparedStaticResRow struct {
	id           string
	nameHMAC     string
	nameFoldHMAC string
	sourceRef    string
}

type preparedAuditRow struct {
	id             string
	idemHash       string
	operationType  string
	identityID     sql.NullString
	permission     string
	enabled        sql.NullInt64
	changed        int
	resultRevision int64
	reasonCode     string
	receiptJSON    string
}

type preparedBatch struct {
	runID           string
	nowMs           int64
	receiptJSON     string
	identities      []preparedIdentityRow
	rules           []preparedRuleRow
	staticTemplates []preparedStaticResRow
	audits          []preparedAuditRow
}

// prepareBatch encrypts all secret/identity/rule payloads and computes all domain-separated HMACs
// strictly in memory BEFORE any SQL statement is executed.
func prepareBatch(keys *CryptoKeyRing, batch TrialMigrationBatch) (*preparedBatch, error) {
	if keys == nil {
		return nil, ErrWrongKey
	}
	now := batch.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	nowMs := now.UnixMilli()

	runID, err := NewRandomID("mr")
	if err != nil {
		return nil, err
	}

	keyToIdentityID := make(map[string]string, len(batch.Identities))
	prepIdentities := make([]preparedIdentityRow, 0, len(batch.Identities))
	auditCount := 0

	for _, idIn := range batch.Identities {
		id, err := NewRandomID("id")
		if err != nil {
			return nil, err
		}
		if _, dup := keyToIdentityID[idIn.Key]; dup {
			return nil, fmt.Errorf("store: duplicate identity key in migration batch")
		}
		keyToIdentityID[idIn.Key] = id

		var lookupDomain string
		switch idIn.Kind {
		case IdentityKindTelegramUID:
			lookupDomain = "identity:tg_uid"
		case IdentityKindTelegramGroup:
			lookupDomain = "identity:tg_group"
		case IdentityKindUsernamePending:
			lookupDomain = "identity:tg_username_pending"
		default:
			return nil, fmt.Errorf("store: unsupported identity kind %q", idIn.Kind)
		}
		lookupHMAC := keys.IndexHMAC(lookupDomain, idIn.LookupValue)

		profileJSON, err := json.Marshal(idIn.Profile)
		if err != nil {
			return nil, fmt.Errorf("store: marshal identity profile: %w", err)
		}
		profileEnc, err := keys.Encrypt(profileJSON, CipherAAD{
			ObjectKind: "identity",
			RecordID:   id,
			OwnerID:    id,
			Field:      "profile_enc",
		})
		if err != nil {
			return nil, err
		}

		prepIdentities = append(prepIdentities, preparedIdentityRow{
			id:               id,
			kind:             idIn.Kind,
			lookupHMAC:       lookupHMAC,
			ownerNamespaceID: "tg:" + id,
			profileEnc:       profileEnc,
			source:           idIn.Source,
			grants:           append([]TrialGrantInput(nil), idIn.Grants...),
		})
		auditCount += len(idIn.Grants)
	}

	prepRules := make([]preparedRuleRow, 0, len(batch.PrivateRules))
	for _, rIn := range batch.PrivateRules {
		ownerID, ok := keyToIdentityID[rIn.OwnerKey]
		if !ok {
			return nil, fmt.Errorf("store: private rule owner missing from prepared identities")
		}
		ruleID, err := NewRandomID("pr")
		if err != nil {
			return nil, err
		}
		nameHMAC := keys.IndexHMAC("private_rule:name_exact", rIn.ExactName)
		nameFoldHMAC := keys.IndexHMAC("private_rule:name_fold", strings.ToLower(rIn.ExactName))

		payloadJSON, err := json.Marshal(rIn.Payload)
		if err != nil {
			return nil, fmt.Errorf("store: marshal private rule payload: %w", err)
		}
		payloadEnc, err := keys.Encrypt(payloadJSON, CipherAAD{
			ObjectKind: "private_rule",
			RecordID:   ruleID,
			OwnerID:    ownerID,
			Field:      "payload_enc",
		})
		if err != nil {
			return nil, err
		}

		prepRules = append(prepRules, preparedRuleRow{
			id:               ruleID,
			ownerIdentityID:  ownerID,
			nameHMAC:         nameHMAC,
			nameFoldHMAC:     nameFoldHMAC,
			status:           rIn.Status,
			quarantineReason: rIn.QuarantineReason,
			payloadEnc:       payloadEnc,
		})
	}

	prepStatic := make([]preparedStaticResRow, 0, len(batch.StaticTemplates))
	for _, stIn := range batch.StaticTemplates {
		resID, err := NewRandomID("sr")
		if err != nil {
			return nil, err
		}
		prepStatic = append(prepStatic, preparedStaticResRow{
			id:           resID,
			nameHMAC:     keys.IndexHMAC("private_rule:name_exact", stIn.ExactName),
			nameFoldHMAC: keys.IndexHMAC("private_rule:name_fold", strings.ToLower(stIn.ExactName)),
			sourceRef:    stIn.SourceRef,
		})
	}

	// Always include 1 batch-level audit operation plus 1 per grant persisted.
	totalAuditOps := 1 + auditCount
	var receiptJSON string
	if batch.BuildReceipt != nil {
		receiptJSON, err = batch.BuildReceipt(runID, now, totalAuditOps)
		if err != nil {
			return nil, err
		}
	} else {
		receiptJSON = "{}"
	}

	audits := make([]preparedAuditRow, 0, totalAuditOps)
	batchAuditID, err := NewRandomID("op")
	if err != nil {
		return nil, err
	}
	audits = append(audits, preparedAuditRow{
		id:             batchAuditID,
		idemHash:       keys.IndexHMAC("grant_op:migrate_batch", batch.PlanID),
		operationType:  "migrate_trial_batch",
		identityID:     sql.NullString{Valid: false},
		permission:     "",
		enabled:        sql.NullInt64{Valid: false},
		changed:        1,
		resultRevision: 0,
		reasonCode:     "trial_migration_applied",
		receiptJSON:    receiptJSON,
	})

	grantSeq := 0
	for _, idRow := range prepIdentities {
		for _, g := range idRow.grants {
			opID, err := NewRandomID("op")
			if err != nil {
				return nil, err
			}
			enVal := int64(0)
			if g.Enabled {
				enVal = 1
			}
			opReceipt, err := json.Marshal(map[string]any{
				"operation_id":    opID,
				"run_id":          runID,
				"identity_id":     idRow.id,
				"permission":      g.Permission,
				"enabled":         g.Enabled,
				"result_revision": 1,
				"reason_code":     g.ReasonCode,
			})
			if err != nil {
				return nil, err
			}
			audits = append(audits, preparedAuditRow{
				id:             opID,
				idemHash:       keys.IndexHMAC("grant_op:migrate_grant", batch.PlanID, strconv.Itoa(grantSeq)),
				operationType:  "migrate_import_grant",
				identityID:     sql.NullString{String: idRow.id, Valid: true},
				permission:     g.Permission,
				enabled:        sql.NullInt64{Int64: enVal, Valid: true},
				changed:        1,
				resultRevision: 1,
				reasonCode:     g.ReasonCode,
				receiptJSON:    string(opReceipt),
			})
			grantSeq++
		}
	}

	return &preparedBatch{
		runID:           runID,
		nowMs:           nowMs,
		receiptJSON:     receiptJSON,
		identities:      prepIdentities,
		rules:           prepRules,
		staticTemplates: prepStatic,
		audits:          audits,
	}, nil
}

// ApplyTrialMigration validates the isolated target database without mutating foreign/existing non-trial
// files, acquires the exclusive target lock, initializes a fresh isolated schema v3 trial DB when absent,
// and commits all encrypted dynamic objects, migration receipt, and audit records in a single atomic transaction.
// Replaying the exact same plan_id returns Replayed=true with the original receipt without modifying any rows.
func ApplyTrialMigration(ctx context.Context, targetPath, configPath string, keys *CryptoKeyRing, batch TrialMigrationBatch) (TrialApplyResult, error) {
	if keys == nil {
		return TrialApplyResult{}, ErrWrongKey
	}
	if strings.TrimSpace(targetPath) == "" {
		return TrialApplyResult{}, errors.New("store: target path is required")
	}
	if strings.TrimSpace(batch.PlanID) == "" {
		return TrialApplyResult{}, errors.New("store: plan_id is required")
	}
	if err := CheckTargetDistinctFromSource(configPath, targetPath); err != nil {
		return TrialApplyResult{}, err
	}

	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return TrialApplyResult{}, fmt.Errorf("store: resolve target path: %w", err)
	}
	absTarget = filepath.Clean(absTarget)

	// Check whether target already exists BEFORE creating directories or lock files.
	_, statErr := os.Lstat(absTarget)
	targetExists := statErr == nil
	if statErr != nil && !os.IsNotExist(statErr) {
		return TrialApplyResult{}, fmt.Errorf("store: stat target: %w", statErr)
	}

	var lock *fileLock
	defer func() {
		if lock != nil {
			_ = lock.Release()
		}
	}()

	if targetExists {
		// Strictly read-only permission & target identity checks BEFORE creating or touching any files.
		if err := checkExistingTargetPermissions(absTarget); err != nil {
			return TrialApplyResult{}, err
		}
		heldExistingLock, lockErr := tryAcquireExistingFileLock(absTarget + ".lock")
		if lockErr != nil {
			return TrialApplyResult{}, lockErr
		}
		lock = heldExistingLock

		insp, err := inspectExistingTrialTargetRO(ctx, absTarget, keys, batch.PlanID)
		if err != nil {
			return TrialApplyResult{}, err
		}
		// Target is verified to be our own trial_migration DB. Ensure we hold the exclusive lock.
		if lock == nil {
			newLock, lockErr := acquireFileLock(absTarget + ".lock")
			if lockErr != nil {
				return TrialApplyResult{}, lockErr
			}
			lock = newLock
			// Re-verify inside lock to eliminate any TOCTOU window.
			insp, err = inspectExistingTrialTargetRO(ctx, absTarget, keys, batch.PlanID)
			if err != nil {
				return TrialApplyResult{}, err
			}
		}
		if insp.state == targetStateReplay {
			// Safe read-only replay: never writes, re-encrypts, grants, or resets revisions.
			return TrialApplyResult{
				Replayed:    true,
				RunID:       insp.runID,
				ReceiptJSON: insp.receiptJSON,
			}, nil
		}
		// Recognizable empty trial DB (e.g. after a previous mid-batch rollback):
		// safely resume by executing the single atomic import transaction.
		return commitBatchIntoTrialDB(ctx, absTarget, keys, batch, false)
	}

	// Target does not exist yet: verify existing parent directory permissions BEFORE mkdir/lock.
	parentDir := filepath.Dir(absTarget)
	if err := checkNewTargetParentPermissions(parentDir); err != nil {
		return TrialApplyResult{}, err
	}
	if err := preparePrivateDataDir(parentDir); err != nil {
		return TrialApplyResult{}, err
	}

	lock, err = acquireFileLock(absTarget + ".lock")
	if err != nil {
		return TrialApplyResult{}, err
	}

	// Re-check existence inside the exclusive lock in case a concurrent apply just created it.
	if _, err := os.Lstat(absTarget); err == nil {
		if err := checkExistingTargetPermissions(absTarget); err != nil {
			return TrialApplyResult{}, err
		}
		insp, err := inspectExistingTrialTargetRO(ctx, absTarget, keys, batch.PlanID)
		if err != nil {
			return TrialApplyResult{}, err
		}
		if insp.state == targetStateReplay {
			return TrialApplyResult{
				Replayed:    true,
				RunID:       insp.runID,
				ReceiptJSON: insp.receiptJSON,
			}, nil
		}
		return commitBatchIntoTrialDB(ctx, absTarget, keys, batch, false)
	} else if !os.IsNotExist(err) {
		return TrialApplyResult{}, fmt.Errorf("store: stat target inside lock: %w", err)
	}

	// Create brand-new isolated trial DB file with 0600 permissions, schema v3, and trial_migration metadata.
	if err := preparePrivateDBFile(absTarget); err != nil {
		return TrialApplyResult{}, err
	}
	return commitBatchIntoTrialDB(ctx, absTarget, keys, batch, true)
}

func commitBatchIntoTrialDB(ctx context.Context, absTarget string, keys *CryptoKeyRing, batch TrialMigrationBatch, isNew bool) (TrialApplyResult, error) {
	// Prepare and encrypt ALL records before opening or writing SQLite.
	prep, err := prepareBatch(keys, batch)
	if err != nil {
		return TrialApplyResult{}, err
	}

	dsn := fmt.Sprintf("file:%s?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)", sqliteURIPath(absTarget))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return TrialApplyResult{}, fmt.Errorf("store: open trial sqlite: %w", err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		`PRAGMA foreign_keys = ON;`,
		`PRAGMA journal_mode = WAL;`,
		`PRAGMA synchronous = FULL;`,
		`PRAGMA busy_timeout = 5000;`,
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			return TrialApplyResult{}, fmt.Errorf("store: apply pragma: %w", err)
		}
	}

	if isNew {
		if err := runMigrations(ctx, db); err != nil {
			return TrialApplyResult{}, err
		}
		if err := initTrialDBMetadata(ctx, db, keys, prep.nowMs); err != nil {
			return TrialApplyResult{}, err
		}
		if err := enforcePrivateAuxFiles(absTarget); err != nil {
			return TrialApplyResult{}, err
		}
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return TrialApplyResult{}, wrapTxErr(ctx, "trial_migration_apply", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Double-check inside the write transaction that no migration run exists yet.
	var existingRuns int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM migration_runs`).Scan(&existingRuns); err != nil {
		return TrialApplyResult{}, wrapTxErr(ctx, "trial_migration_apply", err)
	}
	if existingRuns > 0 {
		var runID, planID, receiptJSON string
		if err := tx.QueryRowContext(ctx, `SELECT id, plan_id, receipt_json FROM migration_runs LIMIT 1`).Scan(&runID, &planID, &receiptJSON); err != nil {
			return TrialApplyResult{}, ErrTargetInconsistentState
		}
		if subtle.ConstantTimeCompare([]byte(planID), []byte(batch.PlanID)) == 1 {
			return TrialApplyResult{Replayed: true, RunID: runID, ReceiptJSON: receiptJSON}, nil
		}
		return TrialApplyResult{}, ErrTargetDifferentPlan
	}

	// 1. Insert migration_runs header row.
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO migration_runs(id, plan_id, policy_version, schema_version, format_version, data_key_id, index_key_id, key_check_digest, source_sha256, counts_json, receipt_json, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		prep.runID, batch.PlanID, batch.PolicyVersion, CurrentSchemaVersion, CryptoEnvelopeVersion,
		keys.DataKeyID(), keys.IndexKeyID(), keys.CombinedKeyCheck(), batch.SourceSHA256,
		batch.CountsJSON, prep.receiptJSON, prep.nowMs,
	); err != nil {
		return TrialApplyResult{}, wrapTxErr(ctx, "trial_migration_apply", err)
	}

	// 2. Insert encrypted identities and their independent grants.
	for _, idRow := range prep.identities {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO identities(id, kind, lookup_hmac, owner_namespace_id, revision, profile_enc, source, migration_run_id, created_at, updated_at)
			 VALUES(?, ?, ?, ?, 1, ?, ?, ?, ?, ?)`,
			idRow.id, idRow.kind, idRow.lookupHMAC, idRow.ownerNamespaceID,
			idRow.profileEnc, idRow.source, prep.runID, prep.nowMs, prep.nowMs,
		); err != nil {
			return TrialApplyResult{}, wrapTxErr(ctx, "trial_migration_apply", err)
		}
		for _, g := range idRow.grants {
			en := 0
			if g.Enabled {
				en = 1
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO grants(identity_id, permission, enabled, source, expires_at, revision, migration_run_id, created_at, updated_at)
				 VALUES(?, ?, ?, ?, NULL, 1, ?, ?, ?)`,
				idRow.id, g.Permission, en, g.Source, prep.runID, prep.nowMs, prep.nowMs,
			); err != nil {
				return TrialApplyResult{}, wrapTxErr(ctx, "trial_migration_apply", err)
			}
		}
	}

	// 3. Insert encrypted private rules (active & quarantined).
	for _, rRow := range prep.rules {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO private_rules(id, owner_identity_id, name_hmac, name_fold_hmac, status, quarantine_reason, payload_enc, migration_run_id, created_at, updated_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			rRow.id, rRow.ownerIdentityID, rRow.nameHMAC, rRow.nameFoldHMAC,
			rRow.status, rRow.quarantineReason, rRow.payloadEnc, prep.runID, prep.nowMs, prep.nowMs,
		); err != nil {
			return TrialApplyResult{}, wrapTxErr(ctx, "trial_migration_apply", err)
		}
	}

	// 4. Insert static template name reservations (exact case-sensitive HMAC only; never into private_rules).
	for _, stRow := range prep.staticTemplates {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO static_name_reservations(id, kind, name_hmac, name_fold_hmac, source_ref, migration_run_id, created_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?)`,
			stRow.id, StaticReservationRuleTemplate, stRow.nameHMAC, stRow.nameFoldHMAC,
			stRow.sourceRef, prep.runID, prep.nowMs,
		); err != nil {
			return TrialApplyResult{}, wrapTxErr(ctx, "trial_migration_apply", err)
		}
	}

	// 5. Insert migration audit operations in the exact same transaction.
	for _, aRow := range prep.audits {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO grant_operations(id, caller_id, idem_hash, request_hash, operation_type, identity_id, permission, enabled, expires_at, changed, result_revision, reason_code, receipt_json, created_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?)`,
			aRow.id, MigrateAuditCallerID, aRow.idemHash, batch.PlanID, aRow.operationType,
			aRow.identityID, aRow.permission, aRow.enabled, aRow.changed, aRow.resultRevision,
			aRow.reasonCode, aRow.receiptJSON, prep.nowMs,
		); err != nil {
			return TrialApplyResult{}, wrapTxErr(ctx, "trial_migration_apply", err)
		}
	}

	if batch.BeforeCommitHook != nil {
		if err := batch.BeforeCommitHook(tx); err != nil {
			return TrialApplyResult{}, wrapRollbackErr("trial_migration_apply", err)
		}
	}

	var commitErr error
	if batch.CommitHook != nil {
		commitErr = batch.CommitHook(tx)
	} else {
		commitErr = tx.Commit()
	}
	if commitErr != nil {
		return TrialApplyResult{}, wrapCommitErr("trial_migration_apply", commitErr)
	}

	if err := enforcePrivateAuxFiles(absTarget); err != nil {
		return TrialApplyResult{}, err
	}

	if batch.AfterCommitBeforeClose != nil {
		if err := batch.AfterCommitBeforeClose(absTarget); err != nil {
			return TrialApplyResult{}, err
		}
	}

	return TrialApplyResult{
		Replayed:    false,
		RunID:       prep.runID,
		ReceiptJSON: prep.receiptJSON,
	}, nil
}

func initTrialDBMetadata(ctx context.Context, db *sql.DB, keys *CryptoKeyRing, nowMs int64) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin trial metadata init: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	entries := []struct {
		k string
		v string
	}{
		{"purpose", DBPurposeTrialMigration},
		{"tool_version", MigrateToolVersion},
		{"data_key_id", keys.DataKeyID()},
		{"data_key_check", keys.DataKeyCheck()},
		{"index_key_id", keys.IndexKeyID()},
		{"index_key_check", keys.IndexKeyCheck()},
		{"created_at", strconv.FormatInt(nowMs, 10)},
	}
	for _, e := range entries {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO db_metadata(key, value, updated_at) VALUES(?, ?, ?)`,
			e.k, e.v, nowMs,
		); err != nil {
			return fmt.Errorf("store: insert trial metadata %q: %w", e.k, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit trial metadata init: %w", err)
	}
	return nil
}

// DecryptIdentityProfile performs authorized in-process authenticated decryption of an identity row's
// encrypted profile using the exact AAD binding (identity, recordID, ownerID=recordID, profile_enc).
func DecryptIdentityProfile(keys *CryptoKeyRing, rec StoredIdentity) (*IdentityProfile, error) {
	pt, err := keys.Decrypt(rec.ProfileEnc, CipherAAD{
		ObjectKind: "identity",
		RecordID:   rec.ID,
		OwnerID:    rec.ID,
		Field:      "profile_enc",
	})
	if err != nil {
		return nil, err
	}
	var p IdentityProfile
	if err := json.Unmarshal(pt, &p); err != nil {
		return nil, ErrEnvelopeInvalid
	}
	return &p, nil
}

// DecryptPrivateRulePayload performs authorized in-process authenticated decryption of a private rule row's
// encrypted payload using the exact AAD binding (private_rule, recordID, ownerIdentityID, payload_enc).
func DecryptPrivateRulePayload(keys *CryptoKeyRing, rec StoredPrivateRule) (*PrivateRulePayload, error) {
	pt, err := keys.Decrypt(rec.PayloadEnc, CipherAAD{
		ObjectKind: "private_rule",
		RecordID:   rec.ID,
		OwnerID:    rec.OwnerIdentityID,
		Field:      "payload_enc",
	})
	if err != nil {
		return nil, err
	}
	var p PrivateRulePayload
	if err := json.Unmarshal(pt, &p); err != nil {
		return nil, ErrEnvelopeInvalid
	}
	return &p, nil
}

// LookupIdentityByTelegramUID locates a numeric personal Telegram identity via its domain-separated
// index HMAC and decrypts its profile in-process.
func (s *Store) LookupIdentityByTelegramUID(ctx context.Context, keys *CryptoKeyRing, uid int64) (*StoredIdentity, *IdentityProfile, error) {
	if keys == nil {
		return nil, nil, ErrWrongKey
	}
	if uid <= 0 {
		return nil, nil, ErrNotFound
	}
	hmacHex := keys.IndexHMAC("identity:tg_uid", strconv.FormatInt(uid, 10))
	return s.lookupIdentityByKindAndHMAC(ctx, keys, IdentityKindTelegramUID, hmacHex)
}

// LookupIdentityByGroupID locates a negative Telegram group chat identity via its domain-separated
// index HMAC and decrypts its profile in-process.
func (s *Store) LookupIdentityByGroupID(ctx context.Context, keys *CryptoKeyRing, chatID int64) (*StoredIdentity, *IdentityProfile, error) {
	if keys == nil {
		return nil, nil, ErrWrongKey
	}
	if chatID >= 0 {
		return nil, nil, ErrNotFound
	}
	hmacHex := keys.IndexHMAC("identity:tg_group", strconv.FormatInt(chatID, 10))
	return s.lookupIdentityByKindAndHMAC(ctx, keys, IdentityKindTelegramGroup, hmacHex)
}

// LookupPendingUsername locates a quarantined username identity via its domain-separated index HMAC.
func (s *Store) LookupPendingUsername(ctx context.Context, keys *CryptoKeyRing, normUsername string) (*StoredIdentity, *IdentityProfile, error) {
	if keys == nil {
		return nil, nil, ErrWrongKey
	}
	hmacHex := keys.IndexHMAC("identity:tg_username_pending", strings.ToLower(strings.TrimPrefix(strings.TrimSpace(normUsername), "@")))
	return s.lookupIdentityByKindAndHMAC(ctx, keys, IdentityKindUsernamePending, hmacHex)
}

func (s *Store) lookupIdentityByKindAndHMAC(ctx context.Context, keys *CryptoKeyRing, kind, lookupHMAC string) (*StoredIdentity, *IdentityProfile, error) {
	var rec StoredIdentity
	var runID sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT id, kind, lookup_hmac, owner_namespace_id, revision, profile_enc, source, migration_run_id, created_at, updated_at
		 FROM identities WHERE kind = ? AND lookup_hmac = ?`,
		kind, lookupHMAC,
	).Scan(&rec.ID, &rec.Kind, &rec.LookupHMAC, &rec.OwnerNamespaceID, &rec.Revision, &rec.ProfileEnc, &rec.Source, &runID, &rec.CreatedAtMs, &rec.UpdatedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	rec.MigrationRunID = runID.String
	prof, err := DecryptIdentityProfile(keys, rec)
	if err != nil {
		return nil, nil, err
	}
	return &rec, prof, nil
}

// ListGrantsByIdentity returns all grants (including revoked rows with Enabled=false) for an identity.
func (s *Store) ListGrantsByIdentity(ctx context.Context, identityID string) ([]StoredGrant, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT identity_id, permission, enabled, source, expires_at, revision, migration_run_id, created_at, updated_at
		 FROM grants WHERE identity_id = ? ORDER BY permission ASC`,
		identityID,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []StoredGrant
	for rows.Next() {
		var g StoredGrant
		var en int
		var exp sql.NullInt64
		var runID sql.NullString
		if err := rows.Scan(&g.IdentityID, &g.Permission, &en, &g.Source, &exp, &g.Revision, &runID, &g.CreatedAtMs, &g.UpdatedAtMs); err != nil {
			return nil, err
		}
		g.Enabled = en == 1
		if exp.Valid {
			v := exp.Int64
			g.ExpiresAtMs = &v
		}
		g.MigrationRunID = runID.String
		out = append(out, g)
	}
	return out, rows.Err()
}

// GetPrivateRuleByOwnerAndExactName retrieves a private rule strictly by owner and case-sensitive exact name HMAC.
// Unless includeQuarantined is true, only status='active' rules are returned so quarantined rules cannot be read or executed.
func (s *Store) GetPrivateRuleByOwnerAndExactName(ctx context.Context, keys *CryptoKeyRing, ownerIdentityID, exactName string, includeQuarantined bool) (*StoredPrivateRule, *PrivateRulePayload, error) {
	if keys == nil {
		return nil, nil, ErrWrongKey
	}
	nameHMAC := keys.IndexHMAC("private_rule:name_exact", exactName)
	query := `SELECT id, owner_identity_id, name_hmac, name_fold_hmac, status, quarantine_reason, payload_enc, migration_run_id, created_at, updated_at
		 FROM private_rules WHERE owner_identity_id = ? AND name_hmac = ?`
	if !includeQuarantined {
		query += ` AND status = 'active'`
	}
	var rec StoredPrivateRule
	err := s.db.QueryRowContext(ctx, query, ownerIdentityID, nameHMAC).Scan(
		&rec.ID, &rec.OwnerIdentityID, &rec.NameHMAC, &rec.NameFoldHMAC,
		&rec.Status, &rec.QuarantineReason, &rec.PayloadEnc, &rec.MigrationRunID,
		&rec.CreatedAtMs, &rec.UpdatedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	payload, err := DecryptPrivateRulePayload(keys, rec)
	if err != nil {
		return nil, nil, err
	}
	return &rec, payload, nil
}

// HasStaticTemplateNameConflict checks exact case-sensitive name collision against reserved static template names.
func (s *Store) HasStaticTemplateNameConflict(ctx context.Context, keys *CryptoKeyRing, exactName string) (bool, error) {
	if keys == nil {
		return false, ErrWrongKey
	}
	nameHMAC := keys.IndexHMAC("private_rule:name_exact", exactName)
	var cnt int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM static_name_reservations WHERE kind = ? AND name_hmac = ?`,
		StaticReservationRuleTemplate, nameHMAC,
	).Scan(&cnt); err != nil {
		return false, err
	}
	return cnt > 0, nil
}

// ListMigrationRuns returns all committed migration run receipts ordered by creation time.
func (s *Store) ListMigrationRuns(ctx context.Context) ([]StoredMigrationRun, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, plan_id, policy_version, schema_version, format_version, data_key_id, index_key_id, key_check_digest, source_sha256, counts_json, receipt_json, created_at
		 FROM migration_runs ORDER BY created_at ASC, id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []StoredMigrationRun
	for rows.Next() {
		var r StoredMigrationRun
		if err := rows.Scan(&r.ID, &r.PlanID, &r.PolicyVersion, &r.SchemaVersion, &r.FormatVersion,
			&r.DataKeyID, &r.IndexKeyID, &r.KeyCheckDigest, &r.SourceSHA256,
			&r.CountsJSON, &r.ReceiptJSON, &r.CreatedAtMs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
