package db

import (
	"context"
	"encoding/json"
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
