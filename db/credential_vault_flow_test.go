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
		Domain: "VAULT-FLOW.example.test", Username: "shared", Password: "common-shared-pw",
	})
	if err != nil {
		t.Fatal(err)
	}
	commonSecond, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{
		Domain: "vault-flow2.example.test", Username: "common-user", Password: "common-pw", AuthType: "bearer", Token: "common-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("vault flow", "verify snapshot", TaskCreateOptions{
		Credentials: []TaskCredentialInput{
			{Domain: " VAULT-FLOW.example.test ", Username: " shared ", AuthType: "basic", Password: "initial-pw", Note: "initial note"},
			{Domain: "vault-empty.example.test", Username: "new-user", Note: "create later"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, task.ID)

	var total int
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&total); err != nil || total != 3 {
		t.Fatalf("task credential rows = %d, want 3 (err=%v)", total, err)
	}
	var origin, source, domain, username, cipher string
	var commonID *int64
	if err := d.QueryRow(`SELECT domain, username, origin, source, COALESCE(secret_ciphertext,''), common_credential_id
FROM task_credentials WHERE task_id=$1 AND username='shared'`, task.ID).Scan(&domain, &username, &origin, &source, &cipher, &commonID); err != nil {
		t.Fatal(err)
	}
	if domain != "vault-flow.example.test" || username != "shared" || origin != "task" || source != "user" || !strings.HasPrefix(cipher, "enc:v1:") || commonID != nil {
		t.Fatalf("initial precedence row = %s/%s %s/%s cipher=%q common=%v", domain, username, origin, source, cipher, commonID)
	}
	var emptyCipher *string
	if err := d.QueryRow(`SELECT secret_ciphertext, origin, source FROM task_credentials WHERE task_id=$1 AND username='new-user'`, task.ID).Scan(&emptyCipher, &origin, &source); err != nil {
		t.Fatal(err)
	}
	if (emptyCipher != nil && *emptyCipher != "") || origin != "task" || source != "user" {
		t.Fatalf("empty initial row changed: cipher=%v %s/%s", emptyCipher, origin, source)
	}
	if err := d.QueryRow(`SELECT origin, source, common_credential_id FROM task_credentials WHERE task_id=$1 AND username='common-user'`, task.ID).Scan(&origin, &source, &commonID); err != nil {
		t.Fatal(err)
	}
	if origin != "common" || source != "user" || commonID == nil || *commonID != commonSecond.ID {
		t.Fatalf("common snapshot row = %s/%s common=%v, want common/user/%d", origin, source, commonID, commonSecond.ID)
	}
	// Snapshot ciphertext must differ from the common source and decrypt only under task AAD.
	var commonCipher, snapshotCipher string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, commonSecond.ID).Scan(&commonCipher); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT secret_ciphertext FROM task_credentials WHERE task_id=$1 AND username='common-user'`, task.ID).Scan(&snapshotCipher); err != nil {
		t.Fatal(err)
	}
	if commonCipher == snapshotCipher {
		t.Fatal("snapshot copied common ciphertext instead of re-encrypting")
	}
	if _, err := openSecret(vault.keys.active, commonCredentialAAD("vault-flow2.example.test", "common-user"), snapshotCipher); err == nil {
		t.Fatal("snapshot ciphertext decrypts under common AAD")
	}
	if _, err := openSecret(vault.keys.active, taskCredentialAAD(task.ID, "vault-flow2.example.test", "common-user"), snapshotCipher); err != nil {
		t.Fatalf("snapshot ciphertext does not decrypt under task AAD: %v", err)
	}

	// DB text never contains plaintext secrets.
	var dump string
	if err := d.QueryRow(`SELECT COALESCE(string_agg(row_to_json(t)::text, '|'),'') FROM (SELECT * FROM task_credentials WHERE task_id=$1) t`, task.ID).Scan(&dump); err != nil {
		t.Fatal(err)
	}
	var commonDump string
	if err := d.QueryRow(`SELECT COALESCE(string_agg(row_to_json(c)::text, '|'),'') FROM (SELECT * FROM common_credentials WHERE domain LIKE 'vault-flow%') c`).Scan(&commonDump); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"initial-pw", "common-pw", "common-shared-pw", "common-token"} {
		if strings.Contains(dump, secret) || strings.Contains(commonDump, secret) {
			t.Fatalf("plaintext secret %q stored in database text", secret)
		}
	}

	meta, err := vault.ListTaskCredentialMetadata(ctx, task.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(meta) != 3 {
		t.Fatalf("metadata count=%d, want 3", len(meta))
	}
	// task origin entries precede common origin, then username ordering.
	if meta[0].Origin != "task" || meta[1].Origin != "task" || meta[2].Origin != "common" {
		t.Fatalf("metadata origin order = %s,%s,%s", meta[0].Origin, meta[1].Origin, meta[2].Origin)
	}
	if meta[0].Username > meta[1].Username {
		t.Fatalf("task metadata not ordered by username: %s > %s", meta[0].Username, meta[1].Username)
	}
	metaJSON, _ := json.Marshal(meta)
	for _, forbidden := range []string{"enc:v1:", "initial-pw", "common-pw", "common-shared-pw"} {
		if strings.Contains(string(metaJSON), forbidden) {
			t.Fatalf("metadata response leaked %q: %s", forbidden, metaJSON)
		}
	}

	// Agent path returns exact domain only, decrypted secrets, and creation instruction.
	forAgent, err := vault.ListTaskCredentialsForAgent(ctx, task.ID, " VAULT-FLOW.EXAMPLE.TEST ")
	if err != nil || len(forAgent) != 1 || forAgent[0].Username != "shared" || forAgent[0].Secret["password"] != "initial-pw" || forAgent[0].CreateAccount {
		t.Fatalf("agent exact domain list = %+v err=%v", forAgent, err)
	}
	emptyEntries, err := vault.ListTaskCredentialsForAgent(ctx, task.ID, "vault-empty.example.test")
	if err != nil || len(emptyEntries) != 1 || emptyEntries[0].HasSecret || !emptyEntries[0].CreateAccount || emptyEntries[0].Instruction == "" || len(emptyEntries[0].Secret) != 0 {
		t.Fatalf("empty initial agent entry = %+v err=%v", emptyEntries, err)
	}
	commonEntries, err := vault.ListTaskCredentialsForAgent(ctx, task.ID, "vault-flow2.example.test")
	if err != nil || len(commonEntries) != 1 || commonEntries[0].Origin != "common" || commonEntries[0].Secret["token"] != "common-token" {
		t.Fatalf("common snapshot agent entry = %+v err=%v", commonEntries, err)
	}
	if unrelated, err := vault.ListTaskCredentialsForAgent(ctx, task.ID, "vault-unrelated.example.test"); err != nil || len(unrelated) != 0 {
		t.Fatalf("unrelated domain returned %+v err=%v", unrelated, err)
	}

	// Agent save overrides common snapshot and allocates new agent-created accounts.
	oldCommonCipher := commonCipher
	saved, err := vault.SaveTaskCredential(ctx, task.ID, TaskCredentialInput{Domain: "vault-flow2.example.test", Username: "common-user", Password: "agent-pw", Note: "override"})
	if err != nil {
		t.Fatal(err)
	}
	if saved.Origin != "task" || saved.Source != "agent" || saved.CommonCredentialID != nil || !saved.HasSecret {
		t.Fatalf("agent override metadata = %+v", saved)
	}
	if _, err := vault.SaveTaskCredential(ctx, task.ID, TaskCredentialInput{Domain: "vault-agent.example.test", Username: "bob", Password: "agent-created-pw"}); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, commonSecond.ID).Scan(&commonCipher); err != nil || commonCipher != oldCommonCipher {
		t.Fatalf("agent save mutated common source row: %v", err)
	}
	overridden, err := vault.ListTaskCredentialsForAgent(ctx, task.ID, "vault-flow2.example.test")
	if err != nil || len(overridden) != 1 || overridden[0].Origin != "task" || overridden[0].Source != "agent" || overridden[0].Secret["password"] != "agent-pw" {
		t.Fatalf("overridden agent entry = %+v err=%v", overridden, err)
	}

	// Common updates affect only future tasks; existing snapshots stay unchanged.
	beforeTask2, _ := d.CreateTaskWithOptions("vault snapshot t2", "snapshot isolation", TaskCreateOptions{})
	cleanupTaskOnDB(t, d, beforeTask2.ID)
	beforeUpdate, err := vault.ListTaskCredentialsForAgent(ctx, beforeTask2.ID, "vault-flow2.example.test")
	if err != nil || len(beforeUpdate) != 1 || beforeUpdate[0].Secret["token"] != "common-token" {
		t.Fatalf("pre-update snapshot = %+v err=%v", beforeUpdate, err)
	}
	if _, err := vault.UpdateCommonCredential(ctx, commonSecond.ID, CommonCredentialInput{
		Domain: "vault-flow2.example.test", Username: "common-user", Password: "rotated-common-pw",
	}); err != nil {
		t.Fatal(err)
	}
	afterTask, err := d.CreateTaskWithOptions("vault snapshot after update", "snapshot isolation", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, afterTask.ID)
	afterUpdate, err := vault.ListTaskCredentialsForAgent(ctx, afterTask.ID, "vault-flow2.example.test")
	if err != nil || len(afterUpdate) != 1 || afterUpdate[0].Secret["password"] != "rotated-common-pw" {
		t.Fatalf("new task snapshot = %+v err=%v", afterUpdate, err)
	}
	stillOld, err := vault.ListTaskCredentialsForAgent(ctx, beforeTask2.ID, "vault-flow2.example.test")
	if err != nil || len(stillOld) != 1 || stillOld[0].Secret["token"] != "common-token" {
		t.Fatalf("existing task changed after common update: %+v err=%v", stillOld, err)
	}
	// T1 override stays agent-pw.
	overridden, err = vault.ListTaskCredentialsForAgent(ctx, task.ID, "vault-flow2.example.test")
	if err != nil || len(overridden) != 1 || overridden[0].Secret["password"] != "agent-pw" {
		t.Fatalf("existing task override changed after common update: %+v err=%v", overridden, err)
	}

	// New common entry is not added to existing tasks.
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "vault-added.example.test", Username: "late-user", Password: "late-pw"}); err != nil {
		t.Fatal(err)
	}
	if n, _ := vault.ListTaskCredentialMetadata(ctx, task.ID, "vault-added.example.test"); len(n) != 0 {
		t.Fatalf("existing task received later common entry: %+v", n)
	}
	task3, err := d.CreateTaskWithOptions("vault snapshot t3", "late common", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, task3.ID)
	lateEntries, err := vault.ListTaskCredentialsForAgent(ctx, task3.ID, "vault-added.example.test")
	if err != nil || len(lateEntries) != 1 || lateEntries[0].Secret["password"] != "late-pw" {
		t.Fatalf("new task did not receive added common entry: %+v err=%v", lateEntries, err)
	}

	// Deleting a common entry nulls snapshot source IDs without deleting snapshots.
	var beforeDeleteCommonID *int64
	if err := d.QueryRow(`SELECT common_credential_id FROM task_credentials WHERE task_id=$1 AND username='common-user'`, beforeTask2.ID).Scan(&beforeDeleteCommonID); err != nil || beforeDeleteCommonID == nil || *beforeDeleteCommonID != commonSecond.ID {
		t.Fatalf("pre-delete snapshot common id = %v err=%v", beforeDeleteCommonID, err)
	}
	if err := vault.DeleteCommonCredential(ctx, commonSecond.ID); err != nil {
		t.Fatal(err)
	}
	if entries, err := vault.ListTaskCredentialsForAgent(ctx, beforeTask2.ID, "vault-flow2.example.test"); err != nil || len(entries) != 1 || entries[0].Origin != "common" || entries[0].Secret["token"] != "common-token" {
		t.Fatalf("snapshot deleted or changed with common row: %+v err=%v", entries, err)
	}
	if entries, err := vault.ListTaskCredentialsForAgent(ctx, task.ID, "vault-flow2.example.test"); err != nil || len(entries) != 1 {
		t.Fatalf("agent override snapshot deleted with common row: %+v err=%v", entries, err)
	}
	var nullCommon *int64
	if err := d.QueryRow(`SELECT common_credential_id FROM task_credentials WHERE task_id=$1 AND username='common-user'`, beforeTask2.ID).Scan(&nullCommon); err != nil || nullCommon != nil {
		t.Fatalf("common_credential_id not nulled on delete: %v err=%v", nullCommon, err)
	}
	if _, err := vault.SaveTaskCredential(ctx, task.ID, TaskCredentialInput{Domain: "vault-only-t1.example.test", Username: "t1-user", Password: "t1-pw"}); err != nil {
		t.Fatal(err)
	}
	if t2List, _ := vault.ListTaskCredentialsForAgent(ctx, beforeTask2.ID, "vault-only-t1.example.test"); len(t2List) != 0 {
		t.Fatalf("task isolation failed: %+v", t2List)
	}
	if _, err := vault.SaveTaskCredential(ctx, beforeTask2.ID, TaskCredentialInput{Domain: "vault-flow2.example.test", Username: "common-user", Password: "t2-save"}); err != nil {
		t.Fatal(err)
	}
	if t1Only, _ := vault.ListTaskCredentialsForAgent(ctx, task.ID, "vault-flow2.example.test"); len(t1Only) != 1 || t1Only[0].Secret["password"] != "agent-pw" {
		t.Fatalf("cross-task overwrite: %+v", t1Only)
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
		{"missing domain", []TaskCredentialInput{{Domain: "", Username: "u", Password: "p"}}},
		{"missing username", []TaskCredentialInput{{Domain: "vault-ok.example.test", Username: " ", Password: "p"}}},
		{"long domain", []TaskCredentialInput{{Domain: strings.Repeat("a", 254) + ".test", Username: "u", Password: "p"}}},
		{"long username", []TaskCredentialInput{{Domain: "vault-ok.example.test", Username: strings.Repeat("u", 321), Password: "p"}}},
		{"long note", []TaskCredentialInput{{Domain: "vault-ok.example.test", Username: "u", Note: strings.Repeat("n", 2001)}}},
		{"long secret", []TaskCredentialInput{{Domain: "vault-ok.example.test", Username: "u", Password: strings.Repeat("p", 33000)}}},
		{"duplicate normalized", []TaskCredentialInput{
			{Domain: "VAULT-DUP.example.test", Username: "u", Password: "p1"},
			{Domain: " vault-dup.example.test ", Username: " u ", Password: "p2"},
		}},
	}
	for _, tc := range invalidTasks {
		if _, err := d.CreateTaskWithOptions("invalid vault task", "should fail", TaskCreateOptions{Credentials: tc.in}); !errors.Is(err, ErrCredentialInvalid) {
			t.Fatalf("%s: err=%v, want ErrCredentialInvalid", tc.name, err)
		}
	}
	var tasksAfter int
	_ = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&tasksAfter)
	if tasksAfter != tasksBefore {
		t.Fatalf("invalid credential task creation leaked task rows: %d -> %d", tasksBefore, tasksAfter)
	}
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "vault-nosecret.example.test", Username: "u"}); !errors.Is(err, ErrCredentialInvalid) {
		t.Fatalf("empty common secret err=%v", err)
	}
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "", Username: "u", Password: "p"}); !errors.Is(err, ErrCredentialInvalid) {
		t.Fatalf("empty common domain err=%v", err)
	}
	normalized, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: " VAULT-NORM.example.test ", Username: " User ", AuthType: " Basic ", Password: "pw", Note: strings.Repeat("n", 2000)})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM common_credentials WHERE id=$1`, normalized.ID)
	if normalized.Domain != "vault-norm.example.test" || normalized.Username != "User" || normalized.AuthType != "Basic" {
		t.Fatalf("normalization = %+v", normalized)
	}
	// Update keeps existing secret when blank secret fields are supplied.
	updated, err := vault.UpdateCommonCredential(ctx, normalized.ID, CommonCredentialInput{Domain: "vault-norm.example.test", Username: "User", AuthType: "bearer", Note: "updated"})
	if err != nil || updated.AuthType != "bearer" || !updated.HasSecret || updated.Note != "updated" {
		t.Fatalf("blank-secret update = %+v err=%v", updated, err)
	}
	var cipherBefore, cipherAfter string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, normalized.ID).Scan(&cipherBefore); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.UpdateCommonCredential(ctx, normalized.ID, CommonCredentialInput{Domain: "vault-norm2.example.test", Username: "User2", AuthType: "bearer"}); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM common_credentials WHERE id=$1`, normalized.ID)
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, normalized.ID).Scan(&cipherAfter); err != nil {
		t.Fatal(err)
	}
	if cipherAfter == cipherBefore {
		t.Fatal("identity change with blank secret reused ciphertext under new AAD")
	}
	entries, err := vault.ListCommonCredentialMetadata(ctx, "vault-norm2.example.test", "", 1, 20)
	if err != nil || entries.Total != 1 || entries.Items[0].Domain != "vault-norm2.example.test" {
		t.Fatalf("renamed common list = %+v err=%v", entries, err)
	}
	other, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "vault-norm3.example.test", Username: "Other", Password: "other-pw"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM common_credentials WHERE id=$1`, other.ID)
	if _, err := vault.UpdateCommonCredential(ctx, normalized.ID, CommonCredentialInput{Domain: "vault-norm3.example.test", Username: "Other"}); !errors.Is(err, ErrCredentialConflict) {
		t.Fatalf("identity conflict err=%v", err)
	}
}

func TestCredentialVaultFeatureFlagAndCreateAtomicity(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault := d.CredentialVault()
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "vault-flag.example.test", Username: "common", Password: "flag-common-pw"}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetBool(SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.ListTaskCredentialMetadata(ctx, 1, ""); !errors.Is(err, ErrCredentialVaultDisabled) {
		t.Fatalf("disabled read err=%v", err)
	}
	var tasksBefore int
	_ = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&tasksBefore)
	if _, err := d.CreateTaskWithOptions("disabled creds", "must not write", TaskCreateOptions{Credentials: []TaskCredentialInput{{Domain: "vault-flag.example.test", Username: "x", Password: "p"}}}); !errors.Is(err, ErrCredentialVaultDisabled) {
		t.Fatalf("disabled task with credentials err=%v", err)
	}
	legacyTask, err := d.CreateTaskWithOptions("disabled vault", "legacy path", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, legacyTask.ID)
	var taskRows int
	_ = d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, legacyTask.ID).Scan(&taskRows)
	if taskRows != 0 {
		t.Fatalf("disabled creation wrote %d task credential rows", taskRows)
	}
	var tasksAfter int
	_ = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&tasksAfter)
	if tasksAfter != tasksBefore+1 {
		t.Fatalf("disabled creation task count %d -> %d", tasksBefore, tasksAfter)
	}
	// Rollback/disable preserves tables and encrypted rows; re-enabling restores reads.
	if err := d.SetBool(SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	page, err := vault.ListCommonCredentialMetadata(ctx, "vault-flag.example.test", "", 1, 20)
	if err != nil || page.Total != 1 || !page.Items[0].HasSecret {
		t.Fatalf("re-enabled list = %+v err=%v", page, err)
	}

	// Encryption failure before commit aborts task creation.
	goodVault := vault
	d.SetCredentialVault(&CredentialVault{db: d, keys: &CredentialKeyring{active: []byte("short")}})
	t.Cleanup(func() { d.SetCredentialVault(goodVault) })
	if _, err := d.CreateTaskWithOptions("encrypt fail", "must rollback", TaskCreateOptions{Credentials: []TaskCredentialInput{{Domain: "vault-encfail.example.test", Username: "u", Password: "p"}}}); err == nil {
		t.Fatal("encryption failure did not fail task creation")
	}
	d.SetCredentialVault(goodVault)
	var afterEncryptFail int
	_ = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&afterEncryptFail)
	if afterEncryptFail != tasksAfter {
		t.Fatalf("encryption failure leaked task: %d vs %d", afterEncryptFail, tasksAfter)
	}

	// Trigger-injected initial-insert failure and common-snapshot failure leave no task/rows.
	if _, err := d.Exec(`CREATE OR REPLACE FUNCTION vault_test_fail_insert() RETURNS trigger AS $$
BEGIN
  IF (TG_TABLE_NAME='task_credentials') THEN
    IF NEW.username='vault-fail-initial' OR (NEW.origin='common' AND NEW.username='vault-fail-snapshot') THEN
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
	if _, err := d.CreateTaskWithOptions("initial insert fail", "rollback", TaskCreateOptions{Credentials: []TaskCredentialInput{{Domain: "vault-initial.example.test", Username: "vault-fail-initial", Password: "p"}}}); err == nil {
		t.Fatal("initial insert failure did not fail task creation")
	}
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "vault-snap.example.test", Username: "vault-fail-snapshot", Password: "p"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM common_credentials WHERE domain='vault-snap.example.test'`) })
	if _, err := d.CreateTaskWithOptions("snapshot insert fail", "rollback", TaskCreateOptions{}); err == nil {
		t.Fatal("snapshot insert failure did not fail task creation")
	}
	var afterFail int
	_ = d.QueryRow(`SELECT count(*) FROM tasks`).Scan(&afterFail)
	var credentialRows int
	_ = d.QueryRow(`SELECT count(*) FROM task_credentials WHERE domain IN ('vault-initial.example.test','vault-snap.example.test')`).Scan(&credentialRows)
	if afterFail != beforeFail || credentialRows != 0 {
		t.Fatalf("fault injection left partial task/credentials: tasks %d->%d rows=%d", beforeFail, afterFail, credentialRows)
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
				Domain: "vault-conc.example.test", Username: "same-user", Password: fmt.Sprintf("pw-%d", i),
			})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent common upsert: %v", err)
		}
	}
	var commonCount int
	if err := d.QueryRow(`SELECT count(*) FROM common_credentials WHERE domain='vault-conc.example.test' AND username='same-user'`).Scan(&commonCount); err != nil || commonCount != 1 {
		t.Fatalf("concurrent common rows = %d err=%v", commonCount, err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM common_credentials WHERE domain='vault-conc.example.test'`) })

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
				Domain: "vault-conc-task.example.test", Username: "same-user", Password: fmt.Sprintf("tpw-%d", i),
			})
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent task save: %v", err)
		}
	}
	var taskCount int
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1 AND domain='vault-conc-task.example.test' AND username='same-user'`, task.ID).Scan(&taskCount); err != nil || taskCount != 1 {
		t.Fatalf("concurrent task rows = %d err=%v", taskCount, err)
	}

	// 20 concurrent creations with shared common state each get a complete snapshot.
	if _, err := d.Exec(`DELETE FROM common_credentials WHERE domain='vault-conc.example.test'`); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "vault-conc-snap.example.test", Username: "u1", Password: "p1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "vault-conc-snap.example.test", Username: "u2", Password: "p2"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM common_credentials WHERE domain='vault-conc-snap.example.test'`) })
	createdIDs := make(chan int64, 20)
	errs = make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			task, err := d.CreateTaskWithOptions("vault conc snapshot", "snapshot all common", TaskCreateOptions{
				Credentials: []TaskCredentialInput{{Domain: "vault-conc-snap.example.test", Username: "u1", Password: fmt.Sprintf("initial-%d", i)}},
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
			t.Fatalf("concurrent create: %v", err)
		}
	}
	for id := range createdIDs {
		cleanupTaskOnDB(t, d, id)
		var rows, snapshot, initial int
		_ = d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, id).Scan(&rows)
		_ = d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1 AND origin='common'`, id).Scan(&snapshot)
		_ = d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1 AND username='u1' AND origin='task'`, id).Scan(&initial)
		if rows != 2 || snapshot != 1 || initial != 1 {
			t.Fatalf("partial concurrent snapshot task %d: rows=%d snapshot=%d initial=%d", id, rows, snapshot, initial)
		}
	}
}

func TestLegacyAssetAuthImportIsExplicitOperatorAction(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault := d.CredentialVault()
	if _, err := d.Exec(`INSERT INTO assets(type, domain, auth) VALUES('root_domain', 'vault-legacy-import.example.test', ARRAY['{"type":"basic","username":"legacy-user","password":"legacy-import-secret"}'::jsonb, '{"type":"basic","username":"","password":"skip-me"}'::jsonb])`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE domain='vault-legacy-import.example.test'`)
		_, _ = d.Exec(`DELETE FROM common_credentials WHERE domain='vault-legacy-import.example.test'`)
	})
	// No automatic backfill on task creation before the explicit operator action.
	before, err := d.CreateTaskWithOptions("before legacy import", "no backfill", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, before.ID)
	if entries, err := vault.ListTaskCredentialsForAgent(ctx, before.ID, "vault-legacy-import.example.test"); err != nil || len(entries) != 0 {
		t.Fatalf("legacy auth auto-backfilled before import: %+v err=%v", entries, err)
	}
	result, err := vault.ImportLegacyAssetAuth(ctx)
	if err != nil || result.Imported < 1 || result.Skipped < 1 {
		t.Fatalf("legacy import result=%+v err=%v", result, err)
	}
	page, err := vault.ListCommonCredentialMetadata(ctx, "vault-legacy-import.example.test", "", 1, 20)
	if err != nil || page.Total != 1 || page.Items[0].Username != "legacy-user" || !page.Items[0].HasSecret {
		t.Fatalf("imported common credential = %+v err=%v", page, err)
	}
	after, err := d.CreateTaskWithOptions("after legacy import", "new task snapshot", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, after.ID)
	entries, err := vault.ListTaskCredentialsForAgent(ctx, after.ID, "vault-legacy-import.example.test")
	if err != nil || len(entries) != 1 || entries[0].Secret["password"] != "legacy-import-secret" || entries[0].Origin != "common" {
		t.Fatalf("imported legacy snapshot = %+v err=%v", entries, err)
	}
	if entries, err := vault.ListTaskCredentialsForAgent(ctx, before.ID, "vault-legacy-import.example.test"); err != nil || len(entries) != 0 {
		t.Fatalf("legacy import modified existing task: %+v err=%v", entries, err)
	}
}
