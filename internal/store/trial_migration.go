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
	DBPurposeTrialMigration   = "trial_migration"
	MigrateToolVersion        = "koigo-migrate-v2"
	TrialPayloadFormatVersion = 2
	MigrateAuditCallerID      = "koigo-migrate"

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
	ErrTargetSameAsSource        = errors.New("store: migration target or its SQLite/lock derived path conflicts with source config")
	ErrTargetNotRegularFile      = errors.New("store: migration target path must be a regular file (not directory or symlink)")
	ErrTargetPermissionsInvalid  = errors.New("store: migration target or directory permissions are too permissive")
	ErrTargetStraySidecar        = errors.New("store: unexpected pre-existing SQLite journal/WAL/SHM/lock sidecar file exists at target")
	ErrTargetNotTrialDB          = errors.New("store: existing target file is not a recognized KoiGo trial migration database")
	ErrTargetForeignDB           = errors.New("store: existing SQLite target belongs to another application")
	ErrTargetExistingNonTrialDB  = errors.New("store: existing KoiGo database is not an isolated trial migration target")
	ErrTargetKeyMismatch         = errors.New("store: provided data or index keys do not match target database key checks")
	ErrTargetLegacyPolicyVersion = errors.New("store: target trial database contains an older migration policy/format batch that cannot be replayed as lossless or overwritten")
	ErrTargetDifferentPlan       = errors.New("store: target trial database already contains a different migration batch")
	ErrTargetInconsistentState   = errors.New("store: target trial database has business rows without a migration run record")
)

var (
	sqliteHeaderMagic      = []byte("SQLite format 3\x00")
	targetReservedSuffixes = []string{"", ".lock", "-wal", "-shm", "-journal"}
	targetSidecarSuffixes  = []string{".lock", "-wal", "-shm", "-journal"}
	newTargetUnsafeSidecar = []string{"-journal", "-wal", "-shm"}
)

// IdentityProfile is the structured identity material encrypted inside identities.profile_enc.
// Numeric IDs are stored as lossless decimal strings.
type IdentityProfile struct {
	Kind        string `json:"kind"`
	TelegramUID string `json:"telegram_uid,omitempty"`
	ChatID      string `json:"chat_id,omitempty"`
	Username    string `json:"username,omitempty"`
}

// LegacyRuleLimits preserves explicit per-rule duration/thread upper bounds declared in legacy
// Koipy configurations strictly as non-authoritative migration metadata. They are explicitly
// separated from default request values and MUST NOT be treated as active KoiGo service
// authorization or used to bypass target service principal quotas/limits.
type LegacyRuleLimits struct {
	UserMaxDuration  *int64 `json:"user_max_duration,omitempty"`
	AdminMaxDuration *int64 `json:"admin_max_duration,omitempty"`
	UserMaxThreads   *int64 `json:"user_max_threads,omitempty"`
	AdminMaxThreads  *int64 `json:"admin_max_threads,omitempty"`
}

// PrivateRuleRuntime stores ALL 35 rule-applicable RuntimeConfig fields losslessly inside
// private_rules.payload_enc without retaining raw legacy YAML text.
// Pointer fields distinguish explicit false / 0 / "" / empty list from absent (nil).
type PrivateRuleRuntime struct {
	PingURL         *string           `json:"ping_url,omitempty"`
	SpeedFiles      *[]string         `json:"speed_files,omitempty"`
	DownloadURL     *string           `json:"download_url,omitempty"`
	UploadURL       *string           `json:"upload_url,omitempty"`
	UploadDuration  *int64            `json:"upload_duration,omitempty"`
	UploadThreading *int64            `json:"upload_threading,omitempty"`
	SpeedNodes      *int64            `json:"speed_nodes,omitempty"`
	SpeedThreads    *int64            `json:"speed_threads,omitempty"`
	Duration        *int64            `json:"duration,omitempty"`
	LegacyLimits    *LegacyRuleLimits `json:"legacy_limits,omitempty"`
	Entrance        *string           `json:"entrance,omitempty"`
	EntranceBool    *bool             `json:"entrance_bool,omitempty"`
	IPStack         *string           `json:"ipstack,omitempty"`
	IPStackBool     *bool             `json:"ipstack_bool,omitempty"`
	LocalIP         *bool             `json:"local_ip,omitempty"`
	NoSpeed         *bool             `json:"no_speed,omitempty"`
	Sort            *string           `json:"sort,omitempty"`
	IncludeFilter   *string           `json:"include_filter,omitempty"`
	ExcludeFilter   *string           `json:"exclude_filter,omitempty"`
	Output          *string           `json:"output,omitempty"`
	Realtime        *bool             `json:"realtime,omitempty"`
	DisableSubCvt   *bool             `json:"disable_subconverter,omitempty"`
	ProtectContent  *bool             `json:"protect_content,omitempty"`
	EnableDNSInject *bool             `json:"enable_dns_inject,omitempty"`
	DNSServers      *[]string         `json:"dns_servers,omitempty"`
	STUNURL         *string           `json:"stun_url,omitempty"`
	PingAverageOver *int64            `json:"ping_average_over,omitempty"`
	TaskRetry       *int64            `json:"task_retry,omitempty"`
	TaskTimeout     *int64            `json:"task_timeout,omitempty"`
	EnableUpload    *bool             `json:"enable_upload,omitempty"`
	GeoClustering   *bool             `json:"geo_clustering,omitempty"`
	UseClashPing    *bool             `json:"use_clash_ping,omitempty"`
}

// PrivateRulePayload is the structured private subscription rule encrypted inside private_rules.payload_enc.
type PrivateRulePayload struct {
	PayloadVersion     int                 `json:"payload_version"`
	Name               string              `json:"name"`
	URL                string              `json:"url"`
	Scripts            []string            `json:"scripts,omitempty"`
	SlaveIDs           []string            `json:"slave_ids,omitempty"`
	Runtime            *PrivateRuleRuntime `json:"runtime,omitempty"`
	ShareApproved      bool                `json:"share_approved"`
	AllowSharedCommand *bool               `json:"allow_shared_command,omitempty"`
	SourceIndex        int                 `json:"source_index"`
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

// CheckTargetDistinctFromSource verifies strictly read-only (never creating files, dirs, or locks)
// that targetPath and all of its SQLite/lock reserved derived paths (.lock, -wal, -shm, -journal):
//  1. do not collide with configPath by canonical path, raw path, or os.SameFile (hardlink/symlink alias),
//  2. are not existing directories, symlinks, or non-regular files, and
//  3. do not have a pre-existing SQLite rollback journal (-journal) or stray -wal/-shm next to a non-existent target.
func CheckTargetDistinctFromSource(configPath, targetPath string) error {
	canonTarget, err := CanonicalTargetPath(targetPath)
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return fmt.Errorf("store: resolve target path: %w", err)
	}
	absTarget = filepath.Clean(absTarget)

	targetBases := []string{canonTarget}
	if !pathsEqual(absTarget, canonTarget) {
		targetBases = append(targetBases, absTarget)
	}

	if strings.TrimSpace(configPath) != "" {
		absCfg, absCfgErr := filepath.Abs(configPath)
		canonCfg, canonCfgErr := CanonicalTargetPath(configPath)
		stCfg, stCfgErr := os.Stat(configPath)
		lstCfg, lstCfgErr := os.Lstat(configPath)

		var cfgBases []string
		if canonCfgErr == nil {
			cfgBases = append(cfgBases, canonCfg)
		}
		if absCfgErr == nil {
			absCfg = filepath.Clean(absCfg)
			if canonCfgErr != nil || !pathsEqual(absCfg, canonCfg) {
				cfgBases = append(cfgBases, absCfg)
			}
		}

		for _, tBase := range targetBases {
			for _, suf := range targetReservedSuffixes {
				tCandidate := tBase + suf
				for _, cBase := range cfgBases {
					if pathsEqual(cBase, tCandidate) {
						return ErrTargetSameAsSource
					}
					if suf != "" && pathsEqual(tBase, cBase+suf) {
						return ErrTargetSameAsSource
					}
				}
				// Compare file identity via os.SameFile to catch hardlinks, symlinks, and mount aliases.
				if stCand, err := os.Stat(tCandidate); err == nil {
					if stCfgErr == nil && os.SameFile(stCfg, stCand) {
						return ErrTargetSameAsSource
					}
					if lstCfgErr == nil && os.SameFile(lstCfg, stCand) {
						return ErrTargetSameAsSource
					}
				}
				if lstCand, err := os.Lstat(tCandidate); err == nil {
					if stCfgErr == nil && os.SameFile(stCfg, lstCand) {
						return ErrTargetSameAsSource
					}
					if lstCfgErr == nil && os.SameFile(lstCfg, lstCand) {
						return ErrTargetSameAsSource
					}
				}
			}
		}
	}

	// Validate target file itself (if present) is a regular file (never dir/symlink).
	targetExists := false
	if info, err := os.Lstat(absTarget); err == nil {
		targetExists = true
		if info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return ErrTargetNotRegularFile
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("store: stat target path: %w", err)
	}

	// Validate all derived sidecar paths:
	// - Never accept a symlink/dir at any derived sidecar path.
	// - Never accept a pre-existing -journal file (a valid WAL-mode KoiGo trial DB never leaves one,
	//   and opening SQLite would delete or replay it!).
	// - Never accept pre-existing -wal or -shm when the target DB itself does not exist yet.
	for _, tBase := range targetBases {
		for _, suf := range targetSidecarSuffixes {
			p := tBase + suf
			info, err := os.Lstat(p)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return fmt.Errorf("store: stat target derived path: %w", err)
			}
			if info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return ErrTargetNotRegularFile
			}
			if suf == "-journal" {
				if isLiveLocked(tBase + ".lock") {
					return ErrDatabaseLocked
				}
				return ErrTargetStraySidecar
			}
			if !targetExists && (suf == "-wal" || suf == "-shm") {
				if info2, err2 := os.Lstat(absTarget); err2 == nil {
					if info2.IsDir() || info2.Mode()&os.ModeSymlink != 0 || !info2.Mode().IsRegular() {
						return ErrTargetNotRegularFile
					}
					targetExists = true
					continue
				}
				if isLiveLocked(tBase + ".lock") {
					return ErrDatabaseLocked
				}
				return ErrTargetStraySidecar
			}
		}
	}
	return nil
}

func isLiveLocked(lockPath string) bool {
	l, err := tryAcquireExistingFileLock(lockPath)
	if err != nil {
		return errors.Is(err, ErrDatabaseLocked)
	}
	if l != nil {
		_ = l.Release()
	}
	return false
}

// CheckPlanTargetSidecars performs the read-only pre-flight check for `plan` that detects
// a pre-existing stray `.lock` file next to a non-existent target DB without acquiring or creating locks.
func CheckPlanTargetSidecars(targetPath string) error {
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return fmt.Errorf("store: resolve target path: %w", err)
	}
	absTarget = filepath.Clean(absTarget)
	if _, err := os.Lstat(absTarget); err == nil {
		return nil // Target already exists (normal replay or empty-trial check handled by apply).
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("store: stat target path: %w", err)
	}
	if _, err := os.Lstat(absTarget + ".lock"); err == nil {
		return ErrTargetStraySidecar
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("store: stat target lock path: %w", err)
	}
	return nil
}

func checkNewTargetNoStraySQLiteSidecars(absTarget string) error {
	for _, suf := range newTargetUnsafeSidecar {
		if _, err := os.Lstat(absTarget + suf); err == nil {
			return ErrTargetStraySidecar
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("store: stat target sidecar: %w", err)
		}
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

func inspectExistingTrialTargetRO(ctx context.Context, absTarget string, keys *CryptoKeyRing, expectedPlanID, expectedPolicyVersion string) (existingTargetInspection, error) {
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
		var runID, planID, policyVer, dataKID, indexKID, keyCheck, receiptJSON string
		var formatVer int
		if err := db.QueryRowContext(ctx,
			`SELECT id, plan_id, policy_version, format_version, data_key_id, index_key_id, key_check_digest, receipt_json FROM migration_runs LIMIT 1`,
		).Scan(&runID, &planID, &policyVer, &formatVer, &dataKID, &indexKID, &keyCheck, &receiptJSON); err != nil {
			return existingTargetInspection{}, ErrTargetInconsistentState
		}
		if subtle.ConstantTimeCompare([]byte(dataKID), []byte(keys.DataKeyID())) != 1 ||
			subtle.ConstantTimeCompare([]byte(indexKID), []byte(keys.IndexKeyID())) != 1 ||
			subtle.ConstantTimeCompare([]byte(keyCheck), []byte(keys.CombinedKeyCheck())) != 1 {
			return existingTargetInspection{}, ErrTargetKeyMismatch
		}
		if formatVer > TrialPayloadFormatVersion {
			return existingTargetInspection{}, fmt.Errorf("%w: format=%d supported=%d", ErrSchemaVersionTooNew, formatVer, TrialPayloadFormatVersion)
		}
		if formatVer < TrialPayloadFormatVersion || (expectedPolicyVersion != "" && policyVer != expectedPolicyVersion) {
			return existingTargetInspection{}, ErrTargetLegacyPolicyVersion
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

		insp, err := inspectExistingTrialTargetRO(ctx, absTarget, keys, batch.PlanID, batch.PolicyVersion)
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
			insp, err = inspectExistingTrialTargetRO(ctx, absTarget, keys, batch.PlanID, batch.PolicyVersion)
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
		// Guard against any pre-existing -journal file before opening SQLite read-write.
		if _, jErr := os.Lstat(absTarget + "-journal"); jErr == nil {
			return TrialApplyResult{}, ErrTargetStraySidecar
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

	// Check for a pre-existing .lock file next to a non-existent target DB BEFORE creating anything:
	// - If currently held by a concurrent apply -> return ErrDatabaseLocked.
	// - If unlocked and target STILL does not exist -> stray pre-existing .lock -> reject without modifying/deleting!
	// - If unlocked and target NOW exists -> concurrent apply just finished -> fall through to replay check!
	if preLock, preLockErr := tryAcquireExistingFileLock(absTarget + ".lock"); preLockErr != nil {
		return TrialApplyResult{}, preLockErr
	} else if preLock != nil {
		lock = preLock
		if _, stErr := os.Lstat(absTarget); os.IsNotExist(stErr) {
			return TrialApplyResult{}, ErrTargetStraySidecar
		} else if stErr != nil {
			return TrialApplyResult{}, fmt.Errorf("store: stat target after existing lock: %w", stErr)
		}
		if err := checkExistingTargetPermissions(absTarget); err != nil {
			return TrialApplyResult{}, err
		}
		insp, err := inspectExistingTrialTargetRO(ctx, absTarget, keys, batch.PlanID, batch.PolicyVersion)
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
		if _, jErr := os.Lstat(absTarget + "-journal"); jErr == nil {
			return TrialApplyResult{}, ErrTargetStraySidecar
		}
		return commitBatchIntoTrialDB(ctx, absTarget, keys, batch, false)
	}

	if err := checkNewTargetNoStraySQLiteSidecars(absTarget); err != nil {
		if errors.Is(err, ErrTargetStraySidecar) && isLiveLocked(absTarget+".lock") {
			return TrialApplyResult{}, ErrDatabaseLocked
		}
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
		insp, err := inspectExistingTrialTargetRO(ctx, absTarget, keys, batch.PlanID, batch.PolicyVersion)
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
		if _, jErr := os.Lstat(absTarget + "-journal"); jErr == nil {
			return TrialApplyResult{}, ErrTargetStraySidecar
		}
		return commitBatchIntoTrialDB(ctx, absTarget, keys, batch, false)
	} else if !os.IsNotExist(err) {
		return TrialApplyResult{}, fmt.Errorf("store: stat target inside lock: %w", err)
	}

	// Re-check no stray -journal/-wal/-shm appeared before creating the new DB file.
	if err := checkNewTargetNoStraySQLiteSidecars(absTarget); err != nil {
		if errors.Is(err, ErrTargetStraySidecar) && isLiveLocked(absTarget+".lock") {
			return TrialApplyResult{}, ErrDatabaseLocked
		}
		return TrialApplyResult{}, err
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
		var runID, planID, policyVer, receiptJSON string
		var formatVer int
		if err := tx.QueryRowContext(ctx, `SELECT id, plan_id, policy_version, format_version, receipt_json FROM migration_runs LIMIT 1`).Scan(&runID, &planID, &policyVer, &formatVer, &receiptJSON); err != nil {
			return TrialApplyResult{}, ErrTargetInconsistentState
		}
		if formatVer > TrialPayloadFormatVersion {
			return TrialApplyResult{}, fmt.Errorf("%w: format=%d supported=%d", ErrSchemaVersionTooNew, formatVer, TrialPayloadFormatVersion)
		}
		if formatVer < TrialPayloadFormatVersion || (batch.PolicyVersion != "" && policyVer != batch.PolicyVersion) {
			return TrialApplyResult{}, ErrTargetLegacyPolicyVersion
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
		prep.runID, batch.PlanID, batch.PolicyVersion, CurrentSchemaVersion, TrialPayloadFormatVersion,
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
