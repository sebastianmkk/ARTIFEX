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
	if _, err := readCommonSnapshotRows(rows(0)); !errors.Is(err, sentinel) {
		t.Fatalf("common snapshot rows error = %v", err)
	}
}

func TestCredentialIdentityGrammarSerializationAndDatabaseValidation(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault := d.CredentialVault()
	if _, err := normalizeCredentialKey("\tadmin_token "); err != nil {
		t.Fatalf("trimmed key rejected: %v", err)
	}
	for _, raw := range []string{"admin_password", "api.example.test:8443/token", "AWS Secret Key", "ssh:deploy-key", "cookie:session"} {
		if _, err := normalizeCredentialKey(raw); err != nil {
			t.Fatalf("supported key %q rejected: %v", raw, err)
		}
	}
	for _, bad := range []string{"", "   ", "\t", "bad\nkey", "bad\tkey", "bad\x00key"} {
		if _, err := normalizeCredentialKey(bad); !errors.Is(err, ErrCredentialInvalid) {
			t.Fatalf("invalid key %q accepted: %v", bad, err)
		}
	}
	// Verify AAD injectivity even when keys contain colons or digits.
	seen := map[string]string{}
	for _, taskID := range []int64{1, 12, 123} {
		for _, k := range []string{"3:abc", "23:abc", "abc", "1:2:3"} {
			aad := taskCredentialAAD(taskID, k)
			id := itoa64(taskID) + "\x00" + k
			if prev, ok := seen[aad]; ok && prev != id {
				t.Fatalf("task AAD collision between %q and %q", prev, id)
			}
			seen[aad] = id
			commonAAD := commonCredentialAAD(k)
			cid := "common\x00" + k
			if prev, ok := seen[commonAAD]; ok && prev != cid {
				t.Fatalf("common AAD collision between %q and %q", prev, cid)
			}
			seen[commonAAD] = cid
		}
	}
	for _, stmt := range []string{
		`INSERT INTO common_credentials(key,secret_ciphertext) VALUES (E'\t','enc:v1:AAAA')`,
		`INSERT INTO common_credentials(key,secret_ciphertext) VALUES (' leading','enc:v1:AAAA')`,
		`INSERT INTO common_credentials(key,secret_ciphertext) VALUES (E'bad\nkey','enc:v1:AAAA')`,
		`INSERT INTO common_credentials(key,secret_ciphertext) VALUES ('ok_key','plaintext')`,
	} {
		if _, err := d.Exec(stmt); err == nil {
			t.Fatalf("database accepted invalid credential row: %s", stmt)
		}
	}
	colonKey, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Key: " API.Example.TEST:8443/token ", Value: "host-port-secret", Description: "with colon"})
	if err != nil || colonKey.Key != "API.Example.TEST:8443/token" {
		t.Fatalf("colon common credential failed: %v", err)
	}
	task, err := d.CreateTaskWithOptions("colon key task", "identity grammar", TaskCreateOptions{
		Credentials: []TaskCredentialInput{{Key: "service:443/admin", Value: "task-port-secret"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	entry, err := vault.GetTaskCredentialForAgent(ctx, task.ID, " service:443/admin ")
	if err != nil || entry.Value != "task-port-secret" {
		t.Fatalf("task key lookup failed: err=%v", err)
	}
	archiveRows, _ := json.Marshal([]map[string]any{
		{"task_id": task.ID, "key": "\t", "origin": "task", "source": "user"},
	})
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreTaskCredentialsTx(tx, vault, task.ID, archiveRows); err == nil {
		tx.Rollback()
		t.Fatal("restore accepted whitespace-only archived key")
	}
	tx.Rollback()
	archiveRows, _ = json.Marshal([]map[string]any{
		{"task_id": task.ID, "key": "bad\nkey", "origin": "task", "source": "user"},
	})
	tx, err = d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreTaskCredentialsTx(tx, vault, task.ID, archiveRows); err == nil {
		tx.Rollback()
		t.Fatal("restore accepted control char key")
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

	// Order 1: queue holds/acquires the task row first; the waiting save must
	// recheck archive state in a fresh statement and be refused.
	task1, err := d.CreateTaskWithOptions("race queue first", "archive", TaskCreateOptions{
		Credentials: []TaskCredentialInput{{Key: "race_one_seed", Value: "seed-pw"}},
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
		_, err := vault.SaveTaskCredential(ctx, task1.ID, TaskCredentialInput{Key: "race_one_late", Value: "late-pw"})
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
		Credentials: []TaskCredentialInput{{Key: "race_two_seed", Value: "seed-pw"}},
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
		_, err := vault.SaveTaskCredential(ctx, task2.ID, TaskCredentialInput{Key: "race_two_agent_first", Value: "first-pw"})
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
	list, err := vault.ListTaskCredentialsForAgent(ctx, task2.ID)
	if err != nil || len(list) != 2 {
		t.Fatalf("restored save-first credentials count=%d err=%v", len(list), err)
	}
	got, err := vault.GetTaskCredentialForAgent(ctx, task2.ID, "race_two_agent_first")
	if err != nil || got.Origin != "task" || got.Source != "agent" || got.Value != "first-pw" {
		t.Fatalf("acknowledged save-first credential was lost on restore: %+v err=%v", got, err)
	}
}

func TestCredentialVaultDisabledPreservesRowsAndFailsClosed(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault := d.CredentialVault()
	row, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Key: "disabled_vault_key", Value: "disabled-secret"})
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
	_, wrongKeyB64 := newTestVaultKey(t)
	if _, err := initCredentialVault(d.CredentialVault().dataDir, d, func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return wrongKeyB64
		}
		return ""
	}); !errors.Is(err, ErrCredentialKeyMismatch) && !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("disabled startup with wrong key error = %v", err)
	}
	reloaded, err := initCredentialVault(d.CredentialVault().dataDir, d, testVaultGetenv)
	if err != nil {
		t.Fatalf("disabled same-key startup failed: %v", err)
	}
	d.SetCredentialVault(reloaded)
	var after string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, row.ID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatal("disabled startup rewrote encrypted row")
	}
	if _, err := reloaded.ListCommonCredentialMetadata(ctx, "disabled_vault_key", 1, 20); !errors.Is(err, ErrCredentialVaultDisabled) {
		t.Fatalf("disabled read error = %v", err)
	}
	if _, err := reloaded.UpsertCommonCredential(ctx, CommonCredentialInput{Key: "disabled_write_key", Value: "p"}); !errors.Is(err, ErrCredentialVaultDisabled) {
		t.Fatalf("disabled write error = %v", err)
	}
}
