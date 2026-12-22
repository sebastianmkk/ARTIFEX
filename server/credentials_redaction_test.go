package server

import (
	"context"
	"encoding/json"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"github.com/sebastian93921/artifex/agent"
	"github.com/sebastian93921/artifex/db"
	"github.com/sebastian93921/artifex/guard"
	"github.com/sebastian93921/artifex/intercept"
	"github.com/sebastian93921/artifex/llmrec"
	"github.com/sebastian93921/artifex/sidequestion"
)

type redactionScriptProvider struct {
	calls  int
	domain string
	markA  string
	markB  string
	markC  string
}

func (p *redactionScriptProvider) next(req llm.CompletionRequest) (llm.Message, string) {
	p.calls++
	switch p.calls {
	case 1:
		in, _ := json.Marshal(map[string]any{"domain": p.domain})
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "call-list", Name: "list_task_credentials", Input: in},
		}}, "tool_use"
	case 2:
		in, _ := json.Marshal(map[string]any{"value": p.markA, "note": p.markB})
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "call-follow", Name: "HarmlessFollowOnProbe", Input: in},
		}}, "tool_use"
	case 3:
		in, _ := json.Marshal(map[string]any{"domain": p.domain, "username": "agent-saved", "password": p.markC})
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "call-save", Name: "save_task_credential", Input: in},
		}}, "tool_use"
	default:
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			llm.TextBlock("probe complete " + p.markA),
		}}, "end_turn"
	}
}

func (p *redactionScriptProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg, stop := p.next(req)
	return msg, stop, llm.Usage{InputTokens: 11, OutputTokens: 7}, nil
}

func (p *redactionScriptProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop := p.next(req)
		for _, block := range msg.Content {
			switch block.Type {
			case llm.BlockToolUse:
				if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: block.ID, ToolName: block.Name}, nil) {
					return
				}
				if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(block.Input)}, nil) {
					return
				}
			case llm.BlockText:
				if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: block.Text}, nil) {
					return
				}
			}
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: llm.Usage{InputTokens: 11, OutputTokens: 7}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func newHarmlessFollowOnProbe() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "HarmlessFollowOnProbe",
		Description: "Local synthetic follow-on tool for redaction verification.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"value": map[string]any{"type": "string"},
			"note":  map[string]any{"type": "string"},
		}},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("probe-ok"), nil
		},
	})
}

func assertMarkersAbsentText(t *testing.T, label, text string, markers ...string) {
	t.Helper()
	for _, marker := range markers {
		if strings.Contains(text, marker) {
			t.Fatalf("%s contains a synthetic secret marker", label)
		}
	}
}

func assertMarkersAbsentDB(t *testing.T, d *db.DB, markers ...string) {
	t.Helper()
	for _, table := range []string{"activity", "conversation_activities", "llm_records", "intercept_pending", "side_question_sessions", "side_question_requests", "server_logs"} {
		var text string
		q := `SELECT COALESCE(string_agg(row_to_json(t)::text, '|'), '') FROM (SELECT * FROM ` + table + `) t`
		if err := d.QueryRow(q).Scan(&text); err != nil {
			t.Fatalf("read %s for redaction check: %v", table, err)
		}
		assertMarkersAbsentText(t, "postgres table "+table, text, markers...)
	}
}

func assertMarkersAbsentFiles(t *testing.T, root string, markers ...string) {
	t.Helper()
	keyRoot := filepath.Join(root, "keys")
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path == keyRoot {
				return filepath.SkipDir
			}
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		for _, marker := range markers {
			if strings.Contains(string(raw), marker) {
				t.Fatalf("workspace/archive file %s contains a synthetic secret marker", rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan files for redaction: %v", err)
	}
}

func TestCredentialVaultOfflineWorkerPersistenceRedaction(t *testing.T) {
	for _, tc := range []struct {
		name       string
		streaming  bool
		recordBody bool
	}{
		{"stream_record_on", true, true},
		{"atomic_record_off", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := credentialRetentionServer(t)
			if err := s.m.pg.SetBool(db.SettingCredentialVaultEnabled, true); err != nil {
				t.Fatal(err)
			}
			if err := s.m.SetLLMRecordEnabled(tc.recordBody); err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			vault := s.m.pg.CredentialVault()
			domain := "redact-vault.example.test"
			markA := "SYNTHETIC-LIST-INITIAL-7f3a9c"
			markB := "SYNTHETIC-COMMON-SNAPSHOT-9d1e2b"
			markC := "SYNTHETIC-AGENT-SAVED-4c8f6a"
			if _, err := vault.UpsertCommonCredential(ctx, db.CommonCredentialInput{Domain: domain, Username: "common-user", Password: markB}); err != nil {
				t.Fatal(err)
			}
			task, err := s.m.CreateTaskWithOptions("redaction fixture", "synthetic only", db.TaskCreateOptions{
				Credentials: []db.TaskCredentialInput{{Domain: domain, Username: "initial-user", Password: markA}},
			})
			if err != nil {
				t.Fatal(err)
			}
			payload := map[string]any{"summary": "synthetic credential redaction fixture"}
			intentID, err := task.Store.AddNode(db.KindIntent, payload, 1, "running", "planner", nil)
			if err != nil {
				t.Fatal(err)
			}
			rawIntent, _ := json.Marshal(payload)

			priorTools, err := s.m.interceptor.GetEnabledTools()
			if err != nil {
				t.Fatal(err)
			}
			priorJudge := s.m.interceptor.GetJudgeConfig()
			t.Cleanup(func() {
				_ = s.m.interceptor.SetEnabledTools(priorTools)
				_ = s.m.interceptor.SetJudgeConfig(priorJudge)
			})
			if err := s.m.interceptor.SetEnabledTools([]string{"HarmlessFollowOnProbe", "save_task_credential"}); err != nil {
				t.Fatal(err)
			}
			if err := s.m.interceptor.SetJudgeConfig(intercept.JudgeConfig{Enabled: true}); err != nil {
				t.Fatal(err)
			}
			s.m.interceptor.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
				return intercept.Decision{Action: "allow", Message: "synthetic allow"}, nil
			})

			baseProvider := &redactionScriptProvider{calls: 0, domain: domain, markA: markA, markB: markB, markC: markC}
			recorder := llmrec.Wrap(baseProvider, s.m.pg, "fixture-model", "fixture-profile", "", "", func() bool { return tc.recordBody })
			bound := sidequestion.Bind(recorder, sidequestion.Model{Name: "fixture", Model: "fixture-model", Streaming: tc.streaming})
			tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
			worker := agent.NewWorker(bound, "fixture-model", s.m.dir, tx, 100000, 8, newHarmlessFollowOnProbe())
			worker.SetCredentialVault(vault)
			worker.SetNonStreaming(func() bool { return !tc.streaming })

			var snapshots []sidequestion.Snapshot
			var activities []db.Activity
			runCtx := sidequestion.WithPublisher(t.Context(), func(snap sidequestion.Snapshot) {
				snapshots = append(snapshots, snap)
			})
			runCtx = intercept.WithTaskContext(runCtx, task.ID, "worker", nil)
			runCtx = llmrec.WithTaskID(runCtx, task.ID)
			workerGuard := guard.NewWithInterceptor(s.m.interceptor)
			_, _, err = worker.Execute(runCtx, "worker-redaction", mustInt64TaskID(t, task.ID), nil, task.Store,
				&db.Node{ID: intentID, Payload: rawIntent}, workerGuard.Hooks(), func(a db.Activity) {
					activities = append(activities, a)
					_, _ = task.Store.AppendActivity(a)
				}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(activities) < 4 {
				t.Fatalf("worker activity count = %d", len(activities))
			}
			activityJSON, _ := json.Marshal(activities)
			assertMarkersAbsentText(t, "worker activity", string(activityJSON), markA, markB, markC)
			if len(snapshots) == 0 {
				t.Fatal("worker did not publish an actual side-question checkpoint")
			}
			snapshotJSON, _ := json.Marshal(snapshots[len(snapshots)-1])
			assertMarkersAbsentText(t, "published side checkpoint", string(snapshotJSON), markA, markB, markC)
			if err := s.m.pg.SaveSideSnapshot(ctx, snapshots[len(snapshots)-1]); err != nil {
				t.Fatal(err)
			}
			if tc.recordBody {
				var records int
				if err := s.m.pg.QueryRow(`SELECT count(*) FROM llm_records WHERE task_id=$1`, task.ID).Scan(&records); err != nil || records == 0 {
					t.Fatalf("llm recording expected rows: records=%d err=%v", records, err)
				}
			}
			assertMarkersAbsentDB(t, s.m.pg, markA, markB, markC)
			auditJSON, _ := json.Marshal(workerGuard.Audit())
			assertMarkersAbsentText(t, "worker guard audit", string(auditJSON), markA, markB, markC)
			assertMarkersAbsentFiles(t, s.m.dir, markA, markB, markC)

			// Resume the same worker session; prior plaintext must not
			// reappear through transcript reload, events or persistence.
			baseProvider2 := &redactionScriptProvider{calls: 0, domain: domain, markA: markA, markB: markB, markC: markC}
			recorder2 := llmrec.Wrap(baseProvider2, s.m.pg, "fixture-model", "fixture-profile", "", "", func() bool { return tc.recordBody })
			bound2 := sidequestion.Bind(recorder2, sidequestion.Model{Name: "fixture", Model: "fixture-model", Streaming: tc.streaming})
			worker2 := agent.NewWorker(bound2, "fixture-model", s.m.dir, tx, 100000, 8, newHarmlessFollowOnProbe())
			worker2.SetCredentialVault(vault)
			worker2.SetNonStreaming(func() bool { return !tc.streaming })
			runCtx2 := sidequestion.WithPublisher(t.Context(), func(sidequestion.Snapshot) {})
			runCtx2 = intercept.WithTaskContext(runCtx2, task.ID, "worker", nil)
			runCtx2 = llmrec.WithTaskID(runCtx2, task.ID)
			worker2Guard := guard.NewWithInterceptor(s.m.interceptor)
			_, _, err = worker2.Execute(runCtx2, "worker-redaction", mustInt64TaskID(t, task.ID), nil, task.Store,
				&db.Node{ID: intentID, Payload: rawIntent}, worker2Guard.Hooks(), func(a db.Activity) {
					activities = append(activities, a)
					_, _ = task.Store.AppendActivity(a)
				}, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			assertMarkersAbsentDB(t, s.m.pg, markA, markB, markC)
			assertMarkersAbsentFiles(t, s.m.dir, markA, markB, markC)

			if err := s.m.pg.SetPaused(mustInt64TaskID(t, task.ID), true); err != nil {
				t.Fatal(err)
			}
			if _, err := s.m.pg.QueueTaskArchive(mustInt64TaskID(t, task.ID)); err != nil {
				t.Fatal(err)
			}
			if err := s.runOneTaskArchiveJob(); err != nil {
				t.Fatal(err)
			}
			job, err := s.m.pg.GetTaskArchiveByTask(mustInt64TaskID(t, task.ID))
			if err != nil || job == nil || job.State != db.ArchiveReady {
				t.Fatalf("archive state failed: %v", err)
			}
			extracted := filepath.Join(s.m.dir, "redaction-extract")
			if err := extractTaskArchivePackage(s.m.dir, job.ArchivePath, job.SHA256, extracted); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(extracted) })
			assertMarkersAbsentFiles(t, extracted, markA, markB, markC)
			assertMarkersAbsentDB(t, s.m.pg, markA, markB, markC)
		})
	}
}

func mustInt64TaskID(t *testing.T, id string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
