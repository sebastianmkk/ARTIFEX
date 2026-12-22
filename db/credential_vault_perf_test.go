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
	expectedDomains := map[string]bool{}
	for i := 0; i < 100; i++ {
		expectedDomains[fmt.Sprintf("perf-common-%03d.example.test", i)] = true
	}
	for i := 0; i < 100; i++ {
		if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{
			Domain: fmt.Sprintf("perf-common-%03d.example.test", i), Username: "perf-user", Password: fmt.Sprintf("perf-password-%03d", i),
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
		t.Fatal("create task with 100 common credentials took")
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
			domain := fmt.Sprintf("perf-common-%03d.example.test", i%100)
			_, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{
				Domain: domain, Username: "perf-user", Password: fmt.Sprintf("perf-updated-%d", i),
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
		page, err := vault.ListCommonCredentialMetadata(ctx, "", "", 1+i%5, 20)
		paginationDurations = append(paginationDurations, time.Since(begin))
		if err != nil {
			close(stopUpdates)
			updateWG.Wait()
			t.Fatal(err)
		}
		if page.Size != 20 || len(page.Items) > 20 || page.Total != 100 {
			close(stopUpdates)
			updateWG.Wait()
			t.Fatal("pagination bounds/stable membership violated: size")
		}
		seenInPage := map[string]bool{}
		for _, item := range page.Items {
			if !expectedDomains[item.Domain] {
				close(stopUpdates)
				updateWG.Wait()
				t.Fatal("pagination returned unexpected domain member")
			}
			if seenInPage[item.Domain] {
				close(stopUpdates)
				updateWG.Wait()
				t.Fatal("pagination returned duplicate domain in one page")
			}
			seenInPage[item.Domain] = true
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
		t.Fatal("common pagination p95")
	}
	allMembers := map[string]bool{}
	for p := 1; p <= 5; p++ {
		page, err := vault.ListCommonCredentialMetadata(ctx, "", "", p, 20)
		if err != nil {
			t.Fatal(err)
		}
		if page.Total != 100 || len(page.Items) != 20 {
			t.Fatal("final pagination page")
		}
		for _, item := range page.Items {
			if allMembers[item.Domain] || !expectedDomains[item.Domain] {
				t.Fatal("final pagination membership unstable or duplicated")
			}
			allMembers[item.Domain] = true
		}
	}
	if len(allMembers) != 100 {
		t.Fatal("final pagination membership count")
	}

	// 1,000 task rows, exact-domain list: p95 <= 100ms over 100 calls.
	listTask, err := d.CreateTaskWithOptions("vault perf list", "1000 credential rows", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, listTask.ID)
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := tx.Prepare(`INSERT INTO task_credentials(task_id,domain,username,auth_type,secret_ciphertext,origin,source)
VALUES($1,$2,$3,'basic',$4,'task','agent')`)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		domain := "perf-other.example.test"
		if i%100 == 0 {
			domain = "perf-target.example.test"
		}
		envelope, err := sealSecret(vault.keys.active, taskCredentialAAD(listTask.ID, domain, fmt.Sprintf("perf-user-%04d", i)), []byte(fmt.Sprintf(`{"password":"perf-secret-%04d"}`, i)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := stmt.Exec(listTask.ID, domain, fmt.Sprintf("perf-user-%04d", i), envelope); err != nil {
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
	listDurations := make([]time.Duration, 0, 100)
	for i := 0; i < 100; i++ {
		begin := time.Now()
		entries, err := vault.ListTaskCredentialsForAgent(ctx, listTask.ID, " perf-target.example.test ")
		listDurations = append(listDurations, time.Since(begin))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 10 {
			t.Fatal("exact domain list returned")
		}
		for _, entry := range entries {
			if entry.Domain != "perf-target.example.test" {
				t.Fatal("unrelated domain returned")
			}
		}
	}
	listP95 := percentile95(listDurations)
	t.Logf("list_task_credentials exact-domain p95: %v", listP95)
	if listP95 > 100*time.Millisecond {
		t.Fatal("list_task_credentials p95")
	}
	explainTx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer explainTx.Rollback()
	if _, err := explainTx.Exec(`SET LOCAL enable_seqscan=off`); err != nil {
		t.Fatal(err)
	}
	rows, err := explainTx.Query(`EXPLAIN (FORMAT TEXT) SELECT id, task_id, domain, username, auth_type, origin, source,
COALESCE(secret_ciphertext,''), COALESCE(note,''), created_at, updated_at
FROM task_credentials WHERE task_id=$1 AND domain=$2
ORDER BY CASE origin WHEN 'task' THEN 0 ELSE 1 END, username, id`, listTask.ID, "perf-target.example.test")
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
	if !strings.Contains(plan.String(), "idx_task_credentials_task_domain") {
		t.Fatal("exact-domain query did not use supporting index:\\n")
	}
}
