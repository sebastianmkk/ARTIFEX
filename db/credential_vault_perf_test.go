package db

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func percentile95(durations []time.Duration) time.Duration {
	if len(durations) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), durations...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	index := int(float64(len(sorted)-1) * 0.95)
	return sorted[index]
}

func TestCredentialVaultPerformanceBudgets(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault := d.CredentialVault()
	expectedKeys := map[string]bool{}
	for i := 0; i < 100; i++ {
		expectedKeys[fmt.Sprintf("perf_common_%03d", i)] = true
	}
	for i := 0; i < 100; i++ {
		if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{
			Key: fmt.Sprintf("perf_common_%03d", i), Value: fmt.Sprintf("perf-secret-%03d", i), Description: "perf fixture",
		}); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	task, err := d.CreateTaskWithOptions("vault perf create", "snapshot 100 common", TaskCreateOptions{})
	createElapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, task.ID)
	var snapshots int
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1 AND origin='common'`, task.ID).Scan(&snapshots); err != nil || snapshots != 100 {
		t.Fatal("snapshot count")
	}
	t.Logf("create task with 100 common credentials: %v", createElapsed)
	if createElapsed > 2*time.Second {
		t.Fatal("create task with 100 common credentials took too long")
	}

	// Common metadata pagination with concurrent updates: p95 <= 200ms over 100 requests.
	var updateWG sync.WaitGroup
	stopUpdates := make(chan struct{})
	updateErrors := make(chan error, 1)
	updateWG.Add(1)
	go func() {
		defer updateWG.Done()
		for i := 0; ; i++ {
			select {
			case <-stopUpdates:
				return
			default:
			}
			key := fmt.Sprintf("perf_common_%03d", i%100)
			_, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{
				Key: key, Value: fmt.Sprintf("perf-updated-%d", i),
			})
			if err != nil {
				select {
				case updateErrors <- err:
				default:
				}
				return
			}
		}
	}()
	paginationDurations := make([]time.Duration, 0, 100)
	for i := 0; i < 100; i++ {
		begin := time.Now()
		page, err := vault.ListCommonCredentialMetadata(ctx, "", 1+i%5, 20)
		paginationDurations = append(paginationDurations, time.Since(begin))
		if err != nil {
			close(stopUpdates)
			updateWG.Wait()
			t.Fatal(err)
		}
		if page.Size != 20 || len(page.Items) > 20 || page.Total != 100 {
			close(stopUpdates)
			updateWG.Wait()
			t.Fatal("pagination bounds/stable membership violated")
		}
		seenInPage := map[string]bool{}
		for _, item := range page.Items {
			if !expectedKeys[item.Key] {
				close(stopUpdates)
				updateWG.Wait()
				t.Fatal("pagination returned unexpected key member")
			}
			if seenInPage[item.Key] {
				close(stopUpdates)
				updateWG.Wait()
				t.Fatal("pagination returned duplicate key in one page")
			}
			seenInPage[item.Key] = true
		}
	}
	close(stopUpdates)
	updateWG.Wait()
	select {
	case <-updateErrors:
		t.Fatal("concurrent update failed")
	default:
	}
	paginationP95 := percentile95(paginationDurations)
	t.Logf("common metadata pagination p95: %v", paginationP95)
	if paginationP95 > 200*time.Millisecond {
		t.Fatal("common pagination p95 exceeded budget")
	}
	allMembers := map[string]bool{}
	for p := 1; p <= 5; p++ {
		page, err := vault.ListCommonCredentialMetadata(ctx, "", p, 20)
		if err != nil {
			t.Fatal(err)
		}
		if page.Total != 100 || len(page.Items) != 20 {
			t.Fatal("final pagination page")
		}
		for _, item := range page.Items {
			if allMembers[item.Key] || !expectedKeys[item.Key] {
				t.Fatal("final pagination membership unstable or duplicated")
			}
			allMembers[item.Key] = true
		}
	}
	if len(allMembers) != 100 {
		t.Fatal("final pagination membership count")
	}

	// 1,000 task rows, exact-key get: p95 <= 100ms over 100 calls.
	listTask, err := d.CreateTaskWithOptions("vault perf list", "1000 credential rows", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, listTask.ID)
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.Prepare(`INSERT INTO task_credentials(task_id,key,secret_ciphertext,origin,source)
VALUES($1,$2,$3,'task','agent')`)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		k := fmt.Sprintf("perf_key_%04d", i)
		envelope, err := sealSecret(vault.keys.active, taskCredentialAAD(listTask.ID, k), []byte(fmt.Sprintf("perf-secret-%04d", i)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stmt.Exec(listTask.ID, k, envelope); err != nil {
			t.Fatal(err)
		}
	}
	if err := stmt.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`ANALYZE task_credentials`); err != nil {
		t.Fatal(err)
	}
	getDurations := make([]time.Duration, 0, 100)
	for i := 0; i < 100; i++ {
		targetKey := fmt.Sprintf("perf_key_%04d", i*10)
		begin := time.Now()
		entry, err := vault.GetTaskCredentialForAgent(ctx, listTask.ID, " "+targetKey+" ")
		getDurations = append(getDurations, time.Since(begin))
		if err != nil {
			t.Fatal(err)
		}
		if entry.Key != targetKey || entry.Value != fmt.Sprintf("perf-secret-%04d", i*10) {
			t.Fatal("exact key get returned wrong credential")
		}
	}
	getP95 := percentile95(getDurations)
	t.Logf("get_task_credential exact-key p95: %v", getP95)
	if getP95 > 100*time.Millisecond {
		t.Fatal("get_task_credential p95 exceeded budget")
	}
	explainTx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer explainTx.Rollback()
	if _, err := explainTx.Exec(`SET LOCAL enable_seqscan=off`); err != nil {
		t.Fatal(err)
	}
	rows, err := explainTx.Query(`EXPLAIN (FORMAT TEXT) SELECT id, task_id, key, origin, source,
COALESCE(secret_ciphertext,''), COALESCE(description,''), created_at, updated_at
FROM task_credentials WHERE task_id=$1 AND key=$2`, listTask.ID, "perf_key_0500")
	if err != nil {
		t.Fatal(err)
	}
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		plan.WriteString(line)
		plan.WriteByte('\n')
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plan.String(), "uq_task_credentials_task_key") {
		t.Fatalf("exact-key query did not use supporting index:\n%s", plan.String())
	}
}
