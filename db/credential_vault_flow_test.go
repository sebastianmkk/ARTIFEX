package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func cleanupTaskOnDB(t *testing.T, d *DB, taskID int64) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
		_ = d.DeleteTask(taskID)
	})
}

func TestTaskCredentialCreationSnapshotPrecedenceAndIsolation(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault := d.CredentialVault()
	commonShared, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{
		Key: "shared_admin_pw", Value: "common-shared-pw", Description: "common shared password",
	})
	if err != nil {
		t.Fatal(err)
	}
	commonSecond, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{
		Key: "common_api_token", Value: "common-token", Description: "shared bearer token",
	})
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("vault flow", "verify snapshot", TaskCreateOptions{
		Credentials: []TaskCredentialInput{
			{Key: " shared_admin_pw ", Value: "initial-pw", Description: "initial override"},
			{Key: "new_account_secret", Description: "create later"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, task.ID)

	var total int
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&total); err != nil || total != 3 {
		t.Fatal("task credential rows")
	}
	var origin, source, key, cipher string
	var commonID *int64
	if err := d.QueryRow(`SELECT key, origin, source, COALESCE(secret_ciphertext,''), common_credential_id
FROM task_credentials WHERE task_id=$1 AND key='shared_admin_pw'`, task.ID).Scan(&key, &origin, &source, &cipher, &commonID); err != nil {
		t.Fatal(err)
	}
	if key != "shared_admin_pw" || origin != "task" || source != "user" || !strings.HasPrefix(cipher, "enc:v1:") || commonID != nil {
		t.Fatal("initial precedence row")
	}
	var emptyCipher *string
	if err := d.QueryRow(`SELECT secret_ciphertext, origin, source FROM task_credentials WHERE task_id=$1 AND key='new_account_secret'`, task.ID).Scan(&emptyCipher, &origin, &source); err != nil {
		t.Fatal(err)
	}
	if (emptyCipher != nil && *emptyCipher != "") || origin != "task" || source != "user" {
		t.Fatal("empty initial row changed")
	}
	if err := d.QueryRow(`SELECT origin, source, common_credential_id FROM task_credentials WHERE task_id=$1 AND key='common_api_token'`, task.ID).Scan(&origin, &source, &commonID); err != nil {
		t.Fatal(err)
	}
	if origin != "common" || source != "user" || commonID == nil || *commonID != commonSecond.ID {
		t.Fatal("common snapshot row")
	}
	// Snapshot ciphertext must differ from the common source and decrypt only under task AAD.
	var commonCipher, snapshotCipher string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, commonSecond.ID).Scan(&commonCipher); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT secret_ciphertext FROM task_credentials WHERE task_id=$1 AND key='common_api_token'`, task.ID).Scan(&snapshotCipher); err != nil {
		t.Fatal(err)
	}
	if commonCipher == snapshotCipher {
		t.Fatal("snapshot copied common ciphertext instead of re-encrypting")
	}
	if _, err := openSecret(vault.keys.active, commonCredentialAAD("common_api_token"), snapshotCipher); err == nil {
		t.Fatal("snapshot ciphertext decrypts under common AAD")
	}
	if _, err := openSecret(vault.keys.active, taskCredentialAAD(task.ID, "common_api_token"), snapshotCipher); err != nil {
		t.Fatal("snapshot ciphertext does not decrypt under task AAD")
	}

	// DB text never contains plaintext secrets.
	var dump string
	if err := d.QueryRow(`SELECT COALESCE(string_agg(row_to_json(t)::text, '|'),'') FROM (SELECT * FROM task_credentials WHERE task_id=$1) t`, task.ID).Scan(&dump); err != nil {
		t.Fatal(err)
	}
	var commonDump string
	if err := d.QueryRow(`SELECT COALESCE(string_agg(row_to_json(c)::text, '|'),'') FROM (SELECT * FROM common_credentials) c`).Scan(&commonDump); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"initial-pw", "common-shared-pw", "common-token"} {
		if strings.Contains(dump, secret) || strings.Contains(commonDump, secret) {
			t.Fatal("plaintext secret leaked into DB")
		}
	}

	meta, err := vault.ListTaskCredentialMetadata(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(meta) != 3 {
		t.Fatal("metadata count")
	}
	// task origin entries precede common origin, then key ordering.
	if meta[0].Origin != "task" || meta[1].Origin != "task" || meta[2].Origin != "common" {
		t.Fatal("metadata origin order")
	}
	if meta[0].Key > meta[1].Key {
		t.Fatal("task metadata not ordered by key")
	}
	metaJSON, _ := json.Marshal(meta)
	for _, forbidden := range []string{"enc:v1:", "initial-pw", "common-shared-pw", "common-token"} {
		if strings.Contains(string(metaJSON), forbidden) {
			t.Fatal("metadata response leaked secret")
		}
	}

	// Agent list returns metadata only (never values) and flags empty initial entries.
	agentList, err := vault.ListTaskCredentialsForAgent(ctx, task.ID)
	if err != nil || len(agentList) != 3 {
		t.Fatalf("agent list count=%d err=%v", len(agentList), err)
	}
	agentListJSON, _ := json.Marshal(agentList)
	for _, forbidden := range []string{"enc:v1:", "initial-pw", "common-shared-pw", "common-token"} {
		if strings.Contains(string(agentListJSON), forbidden) {
			t.Fatal("agent metadata list leaked secret")
		}
	}

	// Agent get returns decrypted value by exact key, or creation instruction when empty.
	gotShared, err := vault.GetTaskCredentialForAgent(ctx, task.ID, " shared_admin_pw ")
	if err != nil || gotShared.Key != "shared_admin_pw" || gotShared.Value != "initial-pw" || gotShared.NeedsValue {
		t.Fatal("agent exact key get")
	}
	gotEmpty, err := vault.GetTaskCredentialForAgent(ctx, task.ID, "new_account_secret")
	if err != nil || gotEmpty.HasValue || !gotEmpty.NeedsValue || gotEmpty.Instruction == "" || gotEmpty.Value != "" {
		t.Fatal("empty initial agent entry")
	}
	gotCommon, err := vault.GetTaskCredentialForAgent(ctx, task.ID, "common_api_token")
	if err != nil || gotCommon.Origin != "common" || gotCommon.Value != "common-token" {
		t.Fatal("common snapshot agent entry")
	}
	if _, err := vault.GetTaskCredentialForAgent(ctx, task.ID, "missing_key"); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("missing key err = %v", err)
	}

	// Agent save overrides common snapshot and allocates new agent-created credentials.
	oldCommonCipher := commonCipher
	saved, err := vault.SaveTaskCredential(ctx, task.ID, TaskCredentialInput{Key: "common_api_token", Value: "agent-token", Description: "override"})
	if err != nil {
		t.Fatal(err)
	}
	if saved.Origin != "task" || saved.Source != "agent" || saved.CommonCredentialID != nil || !saved.HasValue {
		t.Fatal("agent override metadata")
	}
	if _, err := vault.SaveTaskCredential(ctx, task.ID, TaskCredentialInput{Key: "agent_ssh_key", Value: "agent-created-key"}); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, commonSecond.ID).Scan(&commonCipher); err != nil || commonCipher != oldCommonCipher {
		t.Fatal("agent save mutated common source row")
	}
	overridden, err := vault.GetTaskCredentialForAgent(ctx, task.ID, "common_api_token")
	if err != nil || overridden.Origin != "task" || overridden.Source != "agent" || overridden.Value != "agent-token" {
		t.Fatal("overridden agent entry")
	}

	// Common updates affect only future tasks; existing snapshots stay unchanged.
	beforeTask2, _ := d.CreateTaskWithOptions("vault snapshot t2", "snapshot isolation", TaskCreateOptions{})
	cleanupTaskOnDB(t, d, beforeTask2.ID)
	beforeUpdate, err := vault.GetTaskCredentialForAgent(ctx, beforeTask2.ID, "common_api_token")
	if err != nil || beforeUpdate.Value != "common-token" {
		t.Fatal("pre-update snapshot")
	}
	if _, err := vault.UpdateCommonCredential(ctx, commonSecond.ID, CommonCredentialInput{
		Key: "common_api_token", Value: "rotated-common-token",
	}); err != nil {
		t.Fatal(err)
	}
	afterTask, err := d.CreateTaskWithOptions("vault snapshot after update", "snapshot isolation", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, afterTask.ID)
	afterUpdate, err := vault.GetTaskCredentialForAgent(ctx, afterTask.ID, "common_api_token")
	if err != nil || afterUpdate.Value != "rotated-common-token" {
		t.Fatal("new task snapshot")
	}
	stillOld, err := vault.GetTaskCredentialForAgent(ctx, beforeTask2.ID, "common_api_token")
	if err != nil || stillOld.Value != "common-token" {
		t.Fatal("existing task changed after common update")
	}
	overridden, err = vault.GetTaskCredentialForAgent(ctx, task.ID, "common_api_token")
	if err != nil || overridden.Value != "agent-token" {
		t.Fatal("existing task override changed after common update")
	}

	// New common entry is not added to existing tasks.
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Key: "late_common_key", Value: "late-val"}); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.GetTaskCredentialForAgent(ctx, task.ID, "late_common_key"); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatal("existing task received later common entry")
	}
	task3, err := d.CreateTaskWithOptions("vault snapshot t3", "late common", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, task3.ID)
	lateEntry, err := vault.GetTaskCredentialForAgent(ctx, task3.ID, "late_common_key")
	if err != nil || lateEntry.Value != "late-val" {
		t.Fatal("new task did not receive added common entry")
	}

	// Deleting a common entry nulls snapshot source IDs without deleting snapshots.
	var beforeDeleteCommonID *int64
	if err := d.QueryRow(`SELECT common_credential_id FROM task_credentials WHERE task_id=$1 AND key='common_api_token'`, beforeTask2.ID).Scan(&beforeDeleteCommonID); err != nil || beforeDeleteCommonID == nil || *beforeDeleteCommonID != commonSecond.ID {
		t.Fatal("pre-delete snapshot common id")
	}
	if err := vault.DeleteCommonCredential(ctx, commonSecond.ID); err != nil {
		t.Fatal(err)
	}
	if entry, err := vault.GetTaskCredentialForAgent(ctx, beforeTask2.ID, "common_api_token"); err != nil || entry.Origin != "common" || entry.Value != "common-token" {
		t.Fatal("snapshot deleted or changed with common row")
	}
	if _, err := vault.GetTaskCredentialForAgent(ctx, task.ID, "common_api_token"); err != nil {
		t.Fatal("agent override snapshot deleted with common row")
	}
	var nullCommon *int64
	if err := d.QueryRow(`SELECT common_credential_id FROM task_credentials WHERE task_id=$1 AND key='common_api_token'`, beforeTask2.ID).Scan(&nullCommon); err != nil || nullCommon != nil {
		t.Fatal("common_credential_id not nulled on delete")
	}
	if _, err := vault.SaveTaskCredential(ctx, task.ID, TaskCredentialInput{Key: "t1_only_key", Value: "t1-val"}); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.GetTaskCredentialForAgent(ctx, beforeTask2.ID, "t1_only_key"); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatal("task isolation failed")
	}
	if _, err := vault.SaveTaskCredential(ctx, beforeTask2.ID, TaskCredentialInput{Key: "common_api_token", Value: "t2-save"}); err != nil {
		t.Fatal(err)
	}
	if t1Only, err := vault.GetTaskCredentialForAgent(ctx, task.ID, "common_api_token"); err != nil || t1Only.Value != "agent-token" {
		t.Fatal("cross-task overwrite")
	}
	_ = commonShared
}

func TestCredentialInputNormalizationAndValidation(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault := d.CredentialVault()
	var tasksBefore int
	_ = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&tasksBefore)
	invalidTasks := []struct {
		name string
		in   []TaskCredentialInput
	}{
		{"missing key", []TaskCredentialInput{{Key: "", Value: "p"}}},
		{"whitespace key", []TaskCredentialInput{{Key: "   ", Value: "p"}}},
		{"control char in key", []TaskCredentialInput{{Key: "bad\nkey", Value: "p"}}},
		{"long key", []TaskCredentialInput{{Key: strings.Repeat("a", 257), Value: "p"}}},
		{"long description", []TaskCredentialInput{{Key: "ok_key", Description: strings.Repeat("n", 2001)}}},
		{"nul in description", []TaskCredentialInput{{Key: "ok_key", Description: "bad\x00desc"}}},
		{"long value", []TaskCredentialInput{{Key: "ok_key", Value: strings.Repeat("p", 33000)}}},
		{"duplicate normalized", []TaskCredentialInput{
			{Key: "dup_key", Value: "p1"},
			{Key: " dup_key ", Value: "p2"},
		}},
	}
	for _, tc := range invalidTasks {
		if _, err := d.CreateTaskWithOptions("invalid vault task", "should fail", TaskCreateOptions{Credentials: tc.in}); !errors.Is(err, ErrCredentialInvalid) {
			t.Fatalf("%s: expected ErrCredentialInvalid, got %v", tc.name, err)
		}
	}
	var tasksAfter int
	_ = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&tasksAfter)
	if tasksAfter != tasksBefore {
		t.Fatal("invalid credential task creation leaked task rows")
	}
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Key: "no_value_key"}); !errors.Is(err, ErrCredentialInvalid) {
		t.Fatal("empty common value err")
	}
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Key: "", Value: "p"}); !errors.Is(err, ErrCredentialInvalid) {
		t.Fatal("empty common key err")
	}
	normalized, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Key: " App:8443/Token ", Value: "pw", Description: strings.Repeat("n", 2000)})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM common_credentials WHERE id=$1`, normalized.ID)
	if normalized.Key != "App:8443/Token" {
		t.Fatalf("normalized key = %q", normalized.Key)
	}
	// Update keeps existing value when blank value is supplied.
	updated, err := vault.UpdateCommonCredential(ctx, normalized.ID, CommonCredentialInput{Key: "App:8443/Token", Description: "updated"})
	if err != nil || !updated.HasValue || updated.Description != "updated" {
		t.Fatal("blank-value update")
	}
	var cipherBefore, cipherAfter string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, normalized.ID).Scan(&cipherBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.UpdateCommonCredential(ctx, normalized.ID, CommonCredentialInput{Key: "App:8443/Token2", Description: "renamed"}); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM common_credentials WHERE id=$1`, normalized.ID)
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, normalized.ID).Scan(&cipherAfter); err != nil {
		t.Fatal(err)
	}
	if cipherAfter == cipherBefore {
		t.Fatal("key rename with blank value reused ciphertext under old AAD")
	}
	entries, err := vault.ListCommonCredentialMetadata(ctx, "Token2", 1, 20)
	if err != nil || entries.Total != 1 || entries.Items[0].Key != "App:8443/Token2" {
		t.Fatal("renamed common list")
	}
	byDesc, err := vault.ListCommonCredentialMetadata(ctx, "renamed", 1, 20)
	if err != nil || byDesc.Total != 1 || byDesc.Items[0].Key != "App:8443/Token2" {
		t.Fatal("search by description failed")
	}
	other, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Key: "other_key", Value: "other-pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM common_credentials WHERE id=$1`, other.ID)
	if _, err := vault.UpdateCommonCredential(ctx, normalized.ID, CommonCredentialInput{Key: "other_key"}); !errors.Is(err, ErrCredentialConflict) {
		t.Fatal("key conflict err")
	}
}

func TestCredentialVaultFeatureFlagAndCreateAtomicity(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault := d.CredentialVault()
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Key: "flag_common_key", Value: "flag-common-pw"}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetBool(SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.ListTaskCredentialMetadata(ctx, 1); !errors.Is(err, ErrCredentialVaultDisabled) {
		t.Fatal("disabled read err")
	}
	var tasksBefore int
	_ = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&tasksBefore)
	if _, err := d.CreateTaskWithOptions("disabled creds", "must not write", TaskCreateOptions{Credentials: []TaskCredentialInput{{Key: "flag_init_key", Value: "p"}}}); !errors.Is(err, ErrCredentialVaultDisabled) {
		t.Fatal("disabled task with credentials err")
	}
	legacyTask, err := d.CreateTaskWithOptions("disabled vault", "legacy path", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, legacyTask.ID)
	var taskRows int
	_ = d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, legacyTask.ID).Scan(&taskRows)
	if taskRows != 0 {
		t.Fatal("disabled creation wrote")
	}
	var tasksAfter int
	_ = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&tasksAfter)
	if tasksAfter != tasksBefore+1 {
		t.Fatal("disabled creation task count")
	}
	// Rollback/disable preserves tables and encrypted rows; re-enabling restores reads.
	if err := d.SetBool(SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	page, err := vault.ListCommonCredentialMetadata(ctx, "flag_common_key", 1, 20)
	if err != nil || page.Total != 1 || !page.Items[0].HasValue {
		t.Fatal("re-enabled list")
	}

	// Encryption failure before commit aborts task creation.
	goodVault := vault
	d.SetCredentialVault(&CredentialVault{db: d, keys: &CredentialKeyring{active: []byte("short")}})
	t.Cleanup(func() { d.SetCredentialVault(goodVault) })
	if _, err := d.CreateTaskWithOptions("encrypt fail", "must rollback", TaskCreateOptions{Credentials: []TaskCredentialInput{{Key: "encfail_key", Value: "p"}}}); err == nil {
		t.Fatal("encryption failure did not fail task creation")
	}
	d.SetCredentialVault(goodVault)
	var afterEncryptFail int
	_ = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&afterEncryptFail)
	if afterEncryptFail != tasksAfter {
		t.Fatal("encryption failure leaked task")
	}

	// Trigger-injected initial-insert failure and common-snapshot failure leave no task/rows.
	if _, err := d.Exec(`CREATE OR REPLACE FUNCTION vault_test_fail_insert() RETURNS trigger AS $$
BEGIN
  IF (TG_TABLE_NAME='task_credentials') THEN
    IF NEW.key='vault_fail_initial' OR (NEW.origin='common' AND NEW.key='vault_fail_snapshot') THEN
      RAISE EXCEPTION 'injected credential insert failure';
    END IF;
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DROP TRIGGER IF EXISTS vault_test_fail_insert ON task_credentials`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`CREATE TRIGGER vault_test_fail_insert BEFORE INSERT ON task_credentials FOR EACH ROW EXECUTE FUNCTION vault_test_fail_insert()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DROP TRIGGER IF EXISTS vault_test_fail_insert ON task_credentials`)
		_, _ = d.Exec(`DROP FUNCTION IF EXISTS vault_test_fail_insert()`)
	})
	var beforeFail int
	_ = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&beforeFail)
	if _, err := d.CreateTaskWithOptions("initial insert fail", "rollback", TaskCreateOptions{Credentials: []TaskCredentialInput{{Key: "vault_fail_initial", Value: "p"}}}); err == nil {
		t.Fatal("initial insert failure did not fail task creation")
	}
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Key: "vault_fail_snapshot", Value: "p"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM common_credentials WHERE key='vault_fail_snapshot'`) })
	if _, err := d.CreateTaskWithOptions("snapshot insert fail", "rollback", TaskCreateOptions{}); err == nil {
		t.Fatal("snapshot insert failure did not fail task creation")
	}
	var afterFail int
	_ = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&afterFail)
	var credentialRows int
	_ = d.QueryRow(`SELECT count(*) FROM task_credentials WHERE key IN ('vault_fail_initial','vault_fail_snapshot')`).Scan(&credentialRows)
	if afterFail != beforeFail || credentialRows != 0 {
		t.Fatal("fault injection left partial task/credentials")
	}
	_, _ = d.Exec(`DROP TRIGGER vault_test_fail_insert ON task_credentials`)
}

func TestCredentialVaultConcurrency(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault := d.CredentialVault()
	// 20 concurrent common upserts produce one row.
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{
				Key: "conc_shared_key", Value: fmt.Sprintf("pw-%d", i),
			})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal("concurrent common upsert")
		}
	}
	var commonCount int
	if err := d.QueryRow(`SELECT count(*) FROM common_credentials WHERE key='conc_shared_key'`).Scan(&commonCount); err != nil || commonCount != 1 {
		t.Fatal("concurrent common rows")
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM common_credentials WHERE key='conc_shared_key'`) })

	task, err := d.CreateTaskWithOptions("vault concurrency", "save races", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, task.ID)
	errs = make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := vault.SaveTaskCredential(ctx, task.ID, TaskCredentialInput{
				Key: "conc_task_key", Value: fmt.Sprintf("tpw-%d", i),
			})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal("concurrent task save")
		}
	}
	var taskCount int
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1 AND key='conc_task_key'`, task.ID).Scan(&taskCount); err != nil || taskCount != 1 {
		t.Fatal("concurrent task rows")
	}

	// 20 concurrent creations with shared common state each get a complete snapshot.
	if _, err := d.Exec(`DELETE FROM common_credentials WHERE key='conc_shared_key'`); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Key: "conc_snap_1", Value: "p1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Key: "conc_snap_2", Value: "p2"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM common_credentials WHERE key IN ('conc_snap_1','conc_snap_2')`) })
	createdIDs := make(chan int64, 20)
	errs = make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			task, err := d.CreateTaskWithOptions("vault conc snapshot", "snapshot all common", TaskCreateOptions{
				Credentials: []TaskCredentialInput{{Key: "conc_snap_1", Value: fmt.Sprintf("initial-%d", i)}},
			})
			if err == nil {
				createdIDs <- task.ID
			}
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	close(createdIDs)
	for err := range errs {
		if err != nil {
			t.Fatal("concurrent create")
		}
	}
	for id := range createdIDs {
		cleanupTaskOnDB(t, d, id)
		var rows, snapshot, initial int
		_ = d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, id).Scan(&rows)
		_ = d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1 AND origin='common'`, id).Scan(&snapshot)
		_ = d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1 AND key='conc_snap_1' AND origin='task'`, id).Scan(&initial)
		if rows != 2 || snapshot != 1 || initial != 1 {
			t.Fatal("partial concurrent snapshot task")
		}
	}
}
