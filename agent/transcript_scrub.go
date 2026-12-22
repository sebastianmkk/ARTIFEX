package agent

import (
	"context"
	"os"
	"path/filepath"

	"github.com/Autumn-27/norma/transcript"
	"github.com/sebastian93921/artifex/secretredact"
)

type transcriptStoreKey struct{}

func withTranscriptStore(ctx context.Context, tx *transcript.Store) context.Context {
	if tx == nil {
		return ctx
	}
	return context.WithValue(ctx, transcriptStoreKey{}, tx)
}

func transcriptStoreFrom(ctx context.Context) *transcript.Store {
	if ctx == nil {
		return nil
	}
	tx, _ := ctx.Value(transcriptStoreKey{}).(*transcript.Store)
	return tx
}

func scrubTranscriptSession(tx *transcript.Store, sessionID string) {
	if tx == nil || sessionID == "" {
		return
	}
	_ = secretredact.ScrubTranscriptFile(tx.MainPath(sessionID))
	dir := filepath.Join(filepath.Dir(tx.MainPath(sessionID)), sessionID, "subagents")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		_ = secretredact.ScrubTranscriptFile(filepath.Join(dir, entry.Name()))
	}
}
