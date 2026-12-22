package db

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type errCredentialRows struct {
	step  int
	kind  int
	err   error
	close int32
}

func (r *errCredentialRows) Next() bool {
	if r.step == 0 {
		r.step++
		return true
	}
	return false
}

func (r *errCredentialRows) Scan(dest ...any) error {
	switch r.kind {
	case 0:
		for _, d := range dest {
			*d.(*string) = "fixture"
		}
	case 1:
		*dest[0].(*int64) = 7
		for _, d := range dest[1:] {
			*d.(*string) = "fixture"
		}
	default:
		for _, d := range dest {
			*d.(*string) = "fixture"
		}
	}
	return nil
}

func (r *errCredentialRows) Err() error { return r.err }
func (r *errCredentialRows) Close() error {
	atomic.AddInt32(&r.close, 1)
	return nil
}

func TestCredentialVaultRowIterationErrorsPropagate(t *testing.T) {
	sentinel := errors.New("synthetic rows error")
	rows := func(kind int) *errCredentialRows { return &errCredentialRows{kind: kind, err: sentinel} }
	check := func(string, string) error { return nil }
	if err := verifyCommonCredentialRows(rows(0), check); !errors.Is(err, sentinel) {
		t.Fatalf("common verify rows error = %v", err)
	}
	if err := verifyTaskCredentialRows(rows(1), check); !errors.Is(err, sentinel) {
		t.Fatalf("task verify rows error = %v", err)
	}
	if _, err := readRotationRows(rows(1), true); !errors.Is(err, sentinel) {
		t.Fatalf("task rotation rows error = %v", err)
	}
	if _, err := readRotationRows(rows(1), false); !errors.Is(err, sentinel) {
		t.Fatalf("common rotation rows error = %v", err)
	}
	if _, err := readCommonSnapshotRows(rows(0)); !errors.Is(err, sentinel) {
		t.Fatalf("common snapshot rows error = %v", err)
	}
	if _, err := readLegacyAssetRows(rows(0)); !errors.Is(err, sentinel) {
		t.Fatalf("legacy asset rows error = %v", err)
	}
}

func TestCredentialIdentityGrammarSerializationAndDatabaseValidation(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault := d.CredentialVault()
	if _, err := normalizeCredentialDomain("a:b"); !errors.Is(err, ErrCredentialInvalid) {
		t.Fatalf("invalid host:port domain accepted: %v", err)
	}
	if _, err := normalizeCredentialUsername("b:c"); !errors.Is(err, ErrCredentialInvalid) {
		t.Fatalf("colon username accepted: %v", err)
	}
	if _, err := normalizeCredentialDomain("\tapp.example.test"); err != nil {
		t.Fatalf("trimmed domain rejected: %v", err)
	}
	for _, raw := range []string{"Example.TEST", "api.example.test:8443", "127.0.0.1:8080", "[::1]:8443", "::1", "host.test"} {
		if _, err := normalizeCredentialDomain(raw); err != nil {
			t.Fatalf("supported domain %q rejected: %v", raw, err)
		}
	}
	for _, bad := range []string{"", "\t", "a b", "https://app.example.test", "app.example.test/path", "a:b", "user@app.example.test"} {
		if _, err := normalizeCredentialDomain(bad); !errors.Is(err, ErrCredentialInvalid) {
			t.Fatalf("invalid domain %q accepted: %v", bad, err)
		}
	}
	for _, bad := range []string{"", "\t", "a b", "a:b", "bad\nuser"} {
		if _, err := normalizeCredentialUsername(bad); !errors.Is(err, ErrCredentialInvalid) {
			t.Fatalf("invalid username %q accepted: %v", bad, err)
		}
	}
	seen := map[string]string{}
	domains := []string{"example.test", "api.example.test:8443", "127.0.0.1:8080", "[::1]:8443", "::1", "host.test"}
	usernames := []string{"alice", "bob-1", "user.name", "u_2"}
	for _, dom := range domains {
		for _, user := range usernames {
			key := taskCredentialAAD(7, dom, user)
			id := dom + "\x00" + user
			if prev, ok := seen[key]; ok && prev != id {
				t.Fatalf("AAD collision between %q and %q", prev, id)
			}
			seen[key] = id
			commonKey := commonCredentialAAD(dom, user)
			if prev, ok := seen[commonKey]; ok && prev != id {
				t.Fatalf("common AAD collision between %q and %q", prev, id)
			}
			seen[commonKey] = id
		}
	}
	for _, stmt := range []string{
		`INSERT INTO common_credentials(domain,username,secret_ciphertext) VALUES (E'\t','u','enc:v1:AAAA')`,
		`INSERT INTO common_credentials(domain,username,secret_ciphertext) VALUES ('app.example.test',E'\t','enc:v1:AAAA')`,
		`INSERT INTO common_credentials(domain,username,secret_ciphertext) VALUES ('app.example.test','u:v','enc:v1:AAAA')`,
		`INSERT INTO common_credentials(domain,username,secret_ciphertext) VALUES ('app.example.test:bad','u','enc:v1:AAAA')`,
		`INSERT INTO common_credentials(domain,username,secret_ciphertext) VALUES ('https://app.example.test','u','enc:v1:AAAA')`,
		`INSERT INTO common_credentials(domain,username,auth_type,secret_ciphertext) VALUES ('app.example.test','u',E'\t','enc:v1:AAAA')`,
	} {
		if _, err := d.Exec(stmt); err == nil {
			t.Fatalf("database accepted invalid credential row: %s", stmt)
		}
	}
	hostPort, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: " API.Example.TEST:8443 ", Username: "host-user", Password: "host-port-secret"})
	if err != nil || hostPort.Domain != "api.example.test:8443" {
		t.Fatalf("host:port common credential failed: %v", err)
	}
	task, err := d.CreateTaskWithOptions("hostport task", "identity grammar", TaskCreateOptions{
		Credentials: []TaskCredentialInput{{Domain: "Example.test:443", Username: "user-1", Password: "task-port-secret"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := vault.ListTaskCredentialsForAgent(ctx, task.ID, " EXAMPLE.TEST:443 ")
	if err != nil || len(entries) != 1 || entries[0].Secret["password"] != "task-port-secret" {
		t.Fatalf("task host:port lookup failed: count=%d err=%v", len(entries), err)
	}
	archiveRows, _ := json.Marshal([]map[string]any{
		{"task_id": task.ID, "domain": "\t", "username": "u", "auth_type": "basic", "origin": "task", "source": "user"},
	})
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreTaskCredentialsTx(tx, vault, task.ID, archiveRows); err == nil {
		tx.Rollback()
		t.Fatal("restore accepted whitespace-only archived identity")
	}
	tx.Rollback()
	archiveRows, _ = json.Marshal([]map[string]any{
		{"task_id": task.ID, "domain": "ok.example.test", "username": "bad:user", "auth_type": "basic", "origin": "task", "source": "user"},
	})
	tx, err = d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreTaskCredentialsTx(tx, vault, task.ID, archiveRows); err == nil {
		tx.Rollback()
		t.Fatal("restore accepted colon username")
	}
	tx.Rollback()
}

func waitForBlockedLocks(t *testing.T, d *DB, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM pg_locks WHERE NOT granted`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d blocked locks (have %d)", want, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestCredentialVaultSaveAndArchiveSerializeBothLockOrders(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	vault := d.CredentialVault()

	// Order 1: queue holds/acquirers the task row first; the waiting save must
	// recheck archive state in a fresh statement and be refused.
	task1, err := d.CreateTaskWithOptions("race queue first", "archive", TaskCreateOptions{
		Credentials: []TaskCredentialInput{{Domain: "race-one.example.test", Username: "seed", Password: "seed-pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task1.ID, true); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var lockedID int64
	if err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task1.ID).Scan(&lockedID); err != nil {
		t.Fatal(err)
	}
	queueDone := make(chan error, 1)
	go func() {
		_, err := d.QueueTaskArchive(task1.ID)
		queueDone <- err
	}()
	waitForBlockedLocks(t, d, 1)
	saveDone := make(chan error, 1)
	go func() {
		_, err := vault.SaveTaskCredential(ctx, task1.ID, TaskCredentialInput{Domain: "race-one.example.test", Username: "agent-late", Password: "late-pw"})
		saveDone <- err
	}()
	waitForBlockedLocks(t, d, 2)
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-queueDone; err != nil {
		t.Fatalf("queue-first archive failed: %v", err)
	}
	if err := <-saveDone; !errors.Is(err, ErrCredentialTaskMissing) {
		t.Fatalf("save during queued archive error = %v, want ErrCredentialTaskMissing", err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Archiving {
		t.Fatalf("claim after queue-first failed: %v", err)
	}
	snap1, err := d.SnapshotTaskArchive(task1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snap1.DataCounts["task_credentials"] != 1 {
		t.Fatalf("queue-first snapshot credentials = %d, want 1", snap1.DataCounts["task_credentials"])
	}

	// Order 2: the save acquires the task row first and commits; the archive
	// waits, then snapshots the acknowledged save.
	task2, err := d.CreateTaskWithOptions("race save first", "archive", TaskCreateOptions{
		Credentials: []TaskCredentialInput{{Domain: "race-two.example.test", Username: "seed", Password: "seed-pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task2.ID, true); err != nil {
		t.Fatal(err)
	}
	tx, err = d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(`SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, task2.ID).Scan(&lockedID); err != nil {
		t.Fatal(err)
	}
	saveDone = make(chan error, 1)
	go func() {
		_, err := vault.SaveTaskCredential(ctx, task2.ID, TaskCredentialInput{Domain: "race-two.example.test", Username: "agent-first", Password: "first-pw"})
		saveDone <- err
	}()
	waitForBlockedLocks(t, d, 1)
	queueDone = make(chan error, 1)
	go func() {
		_, err := d.QueueTaskArchive(task2.ID)
		queueDone <- err
	}()
	waitForBlockedLocks(t, d, 2)
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-saveDone; err != nil {
		t.Fatalf("save-first save failed: %v", err)
	}
	if err := <-queueDone; err != nil {
		t.Fatalf("save-first queue failed: %v", err)
	}
	claimed, err = d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Archiving || claimed.TaskID != task2.ID {
		t.Fatalf("claim after save-first failed: %v", err)
	}
	snap2, err := d.SnapshotTaskArchive(task2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snap2.DataCounts["task_credentials"] != 2 {
		t.Fatalf("save-first snapshot credentials = %d, want 2", snap2.DataCounts["task_credentials"])
	}
	path := "/tmp/race-two-fixture.tar.zst"
	if err := d.CompleteTaskArchive(claimed.ID, snap2, path, "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(claimed.ID); err != nil {
		t.Fatal(err)
	}
	restoreClaim, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || restoreClaim == nil || restoreClaim.State != Restoring {
		t.Fatalf("restore claim failed: %v", err)
	}
	if _, err := d.RestoreTaskArchive(claimed.ID, snap2, 0); err != nil {
		t.Fatalf("restore after save-first failed: %v", err)
	}
	if _, err := vault.ListTaskCredentialsForAgent(ctx, task2.ID, "race-two.example.test"); err != nil {
		t.Fatal(err)
	}
	entries, err := vault.ListTaskCredentialsForAgent(ctx, task2.ID, "race-two.example.test")
	if err != nil || len(entries) != 2 {
		t.Fatalf("restored save-first credentials count=%d err=%v", len(entries), err)
	}
	found := false
	for _, e := range entries {
		if e.Username == "agent-first" && e.Origin == "task" && e.Source == "agent" && e.Secret["password"] == "first-pw" {
			found = true
		}
	}
	if !found {
		t.Fatal("acknowledged save-first credential was lost on restore")
	}
}

func TestCredentialVaultDisabledRotationPreservesRows(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault := d.CredentialVault()
	row, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "disabled-rotate.example.test", Username: "u", Password: "disabled-secret"})
	if err != nil {
		t.Fatal(err)
	}
	var before string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, row.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := d.SetBool(SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	_, newKeyB64 := newTestVaultKey(t)
	newKey, err := ParseCredentialKey(newKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewCredentialKeyring(newKey, testVaultKeyBytes(t))
	if err != nil {
		t.Fatal(err)
	}
	disabledVault, err := NewCredentialVault(d, ring)
	if err != nil {
		t.Fatal(err)
	}
	disabledVault.dataDir = vault.dataDir
	d.SetCredentialVault(disabledVault)
	if _, err := disabledVault.Rotate(ctx, 100); !errors.Is(err, ErrCredentialVaultDisabled) {
		t.Fatalf("disabled rotation error = %v, want ErrCredentialVaultDisabled", err)
	}
	var after string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, row.ID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatal("disabled rotation rewrote encrypted row")
	}
	if _, err := disabledVault.ListCommonCredentialMetadata(ctx, "disabled-rotate.example.test", "", 1, 20); !errors.Is(err, ErrCredentialVaultDisabled) {
		t.Fatalf("disabled read error = %v", err)
	}
}

func TestLegacyAssetAuthImportConflictsAndExplicitReplacement(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault := d.CredentialVault()
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "legacy-conflict.example.test", Username: "existing", Password: "current-secret"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO assets(type, domain, auth) VALUES ('root_domain','legacy-conflict.example.test', ARRAY[
		'{"type":"basic","username":"existing","password":"legacy-secret"}'::jsonb,
		'{"type":"basic","username":"new-user","password":"legacy-new-secret"}'::jsonb
	])`); err != nil {
		t.Fatal(err)
	}
	res, err := vault.ImportLegacyAssetAuth(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Imported != 1 || res.Conflicts != 1 || res.Skipped != 1 || res.Replaced != 0 {
		t.Fatalf("default legacy import result = %+v", res)
	}
	page, err := vault.ListCommonCredentialMetadata(ctx, "legacy-conflict.example.test", "", 1, 20)
	if err != nil || page.Total != 2 {
		t.Fatalf("common after default import total=%d err=%v", page.Total, err)
	}
	task, err := d.CreateTaskWithOptions("legacy conflict readback", "read", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := vault.ListTaskCredentialsForAgent(ctx, task.ID, "legacy-conflict.example.test")
	if err != nil || len(got) != 2 {
		t.Fatalf("imported snapshot count=%d err=%v", len(got), err)
	}
	foundExisting := false
	for _, e := range got {
		if e.Username == "existing" {
			foundExisting = true
			if e.Secret["password"] != "current-secret" {
				t.Fatal("default import replaced existing common credential")
			}
		}
	}
	if !foundExisting {
		t.Fatal("existing common credential missing from snapshot")
	}
	res, err = vault.ImportLegacyAssetAuth(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.Replaced != 2 || res.Imported != 2 || res.Conflicts != 2 {
		t.Fatalf("explicit replacement import result = %+v", res)
	}
	task2, err := d.CreateTaskWithOptions("legacy replaced readback", "read", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got, err = vault.ListTaskCredentialsForAgent(ctx, task2.ID, "legacy-conflict.example.test")
	if err != nil {
		t.Fatal(err)
	}
	replaced := false
	for _, e := range got {
		if e.Username == "existing" && e.Secret["password"] == "legacy-secret" {
			replaced = true
		}
	}
	if !replaced {
		t.Fatal("explicit replacement did not update existing common credential")
	}
}
