package db

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// TaskArchivePurge is a durable record that a deleted archive's owned files
// still need confirmed removal. It commits atomically with metadata deletion.
type TaskArchivePurge struct {
	ArchiveID      int64
	TaskID         int64
	ArchivePath    string
	SHA256         string
	CompressedSize int64
	DataCounts     json.RawMessage
	CreatedAt      time.Time
}

func (v *CredentialVault) pendingPurges(ctx context.Context) ([]TaskArchivePurge, error) {
	rows, err := v.db.QueryContext(ctx, `SELECT archive_id, task_id, archive_path, sha256, compressed_size, data_counts::text, created_at
FROM task_archive_purges ORDER BY archive_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskArchivePurge
	for rows.Next() {
		var p TaskArchivePurge
		var counts string
		if err := rows.Scan(&p.ArchiveID, &p.TaskID, &p.ArchivePath, &p.SHA256, &p.CompressedSize, &counts, &p.CreatedAt); err != nil {
			return nil, err
		}
		p.DataCounts = json.RawMessage(counts)
		out = append(out, p)
	}
	return out, rows.Err()
}

// PendingTaskArchivePurges lists final-delete payload removals awaiting
// confirmed removal.
func (d *DB) PendingTaskArchivePurges(ctx context.Context) ([]TaskArchivePurge, error) {
	v := &CredentialVault{db: d}
	return v.pendingPurges(ctx)
}

// PendingTaskArchivePurgeIDs returns only the archive identities with an
// unconfirmed final-delete purge.
func (d *DB) PendingTaskArchivePurgeIDs(ctx context.Context) (map[int64]bool, error) {
	rows, err := d.QueryContext(ctx, `SELECT archive_id FROM task_archive_purges`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// CompleteTaskArchivePurge clears the pending-purge row only after the caller
// has confirmed every owned payload remnant is gone.
func (d *DB) CompleteTaskArchivePurge(ctx context.Context, archiveID int64) error {
	_, err := d.ExecContext(ctx, `DELETE FROM task_archive_purges WHERE archive_id=$1`, archiveID)
	return err
}

func (v *CredentialVault) rotationJournalTemps(f *vaultFS) (map[string]bool, error) {
	dir := filepath.Join(f.dir, credentialKeyDirName)
	entries, err := f.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	temps := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, "rotation-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		idText := strings.TrimSuffix(strings.TrimPrefix(name, "rotation-"), ".json")
		archiveID, err := strconv.ParseInt(idText, 10, 64)
		if err != nil || archiveID <= 0 {
			return nil, ErrCredentialVaultKey
		}
		journal, ok, err := v.readColdJournal(f, archiveID)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		if journal.Temp != "" {
			temps[filepath.Clean(journal.Temp)] = true
		}
	}
	return temps, nil
}

// RotationJournalTempPaths lists rotation temps referenced by existing
// keys/rotation-<id>.json journals so startup cleanup preserves them.
func RotationJournalTempPaths(dataDir string) (map[string]bool, error) {
	if strings.TrimSpace(dataDir) == "" {
		return map[string]bool{}, nil
	}
	f, err := openVaultFS(dataDir)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	v := &CredentialVault{dataDir: f.dir}
	return v.rotationJournalTemps(f)
}

func (v *CredentialVault) clearRotationJournalFS(f *vaultFS, archiveID int64) error {
	journal, ok, err := v.readColdJournal(f, archiveID)
	if err != nil {
		return err
	}
	if ok && journal.Temp != "" {
		if err := f.Remove(journal.Temp); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return v.removeRotationJournalFS(f, archiveID)
}

// ClearRotationJournal removes one archive's stale rotation temp and journal
// after the archive is permanently deleted.
func ClearRotationJournal(dataDir string, archiveID int64) error {
	if strings.TrimSpace(dataDir) == "" || archiveID <= 0 {
		return nil
	}
	f, err := openVaultFS(dataDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	v := &CredentialVault{dataDir: f.dir}
	return v.clearRotationJournalFS(f, archiveID)
}
