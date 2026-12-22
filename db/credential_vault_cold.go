package db

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/klauspost/compress/zstd"
)

type coldCredentialArchive struct {
	ID             int64
	TaskID         int64
	State          string
	ArchivePath    string
	SHA256         string
	OriginalSize   int64
	CompressedSize int64
	DataCounts     json.RawMessage
}

type coldCredentialRow struct {
	TaskID     int64
	Domain     string
	Username   string
	Origin     string
	Source     string
	Ciphertext string
}

type coldPackageRecord struct {
	Archive       coldCredentialArchive
	Path          string
	Exists        bool
	Rows          []coldCredentialRow
	ManifestID    int64
	ManifestCount *int64
	EncryptedRows int
	Restored      bool
	PurgeOnly     bool
}

func (v *CredentialVault) openColdFS() (*vaultFS, error) {
	if v == nil || v.dataDir == "" {
		return nil, ErrCredentialVaultKey
	}
	return openVaultFS(v.dataDir)
}

func (v *CredentialVault) coldArchives(ctx context.Context) ([]coldCredentialArchive, error) {
	rows, err := v.db.QueryContext(ctx, `SELECT id, task_id, state, archive_path, COALESCE(sha256,''), original_size, compressed_size, data_counts
FROM task_archives
WHERE archive_path <> ''
ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []coldCredentialArchive
	for rows.Next() {
		var a coldCredentialArchive
		if err := rows.Scan(&a.ID, &a.TaskID, &a.State, &a.ArchivePath, &a.SHA256, &a.OriginalSize, &a.CompressedSize, &a.DataCounts); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func coldArchiveDeleting(state string) bool {
	return state == DeleteQueued || state == Deleting || state == DeleteFailed
}

func coldArchiveRestoring(state string) bool {
	return state == Restoring || state == RestoreFailed || state == RestoreQueued
}

func (v *CredentialVault) taskRestored(ctx context.Context, archiveID, taskID int64) (bool, error) {
	var restored bool
	err := v.db.QueryRowContext(ctx, `SELECT task.deleted_at IS NULL AND task.archived_at IS NULL
FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
WHERE archive.id=$1 AND archive.task_id=$2`, archiveID, taskID).Scan(&restored)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return restored, err
}

func resolveColdPackagePathFS(f *vaultFS, a coldCredentialArchive) (string, bool, error) {
	if a.ArchivePath == "" {
		return "", false, nil
	}
	archiveRoot := filepath.Join(f.dir, "archives", "tasks")
	if !pathUnderDir(archiveRoot, a.ArchivePath) {
		return "", false, ErrCredentialVaultKey
	}
	staged := fmt.Sprintf("%s.deleting-%d", a.ArchivePath, a.ID)
	recovery := staged + ".recovery"
	type candidate struct {
		path string
		info os.FileInfo
	}
	var found []candidate
	for _, path := range []string{a.ArchivePath, staged, recovery} {
		info, err := f.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", false, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", false, ErrCredentialVaultKey
		}
		found = append(found, candidate{path: path, info: info})
	}
	switch len(found) {
	case 0:
		return "", false, nil
	case 1:
		return found[0].path, true, nil
	case 2:
		// Only a package and its recovery hard link may coexist, and only when
		// both names still reference the same file.
		if found[1].path == recovery && os.SameFile(found[0].info, found[1].info) {
			return found[0].path, true, nil
		}
	}
	return "", false, ErrCredentialVaultKey
}

func pathUnderDir(base, target string) bool {
	base, err1 := filepath.Abs(base)
	target, err2 := filepath.Abs(target)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(base, target)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func readColdManifestFS(f *vaultFS, path string) ([]map[string]any, *TaskArchiveSnapshot, error) {
	file, err := f.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	decoder, err := zstd.NewReader(file)
	if err != nil {
		return nil, nil, err
	}
	defer decoder.Close()
	reader := tar.NewReader(decoder)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil, nil, ErrCredentialVaultKey
		}
		if err != nil {
			return nil, nil, err
		}
		name := filepath.ToSlash(filepath.Clean(header.Name))
		if name != "manifest.json" {
			continue
		}
		if header.Size < 0 || header.Size > 256<<20 {
			return nil, nil, ErrCredentialVaultKey
		}
		raw, err := io.ReadAll(io.LimitReader(reader, header.Size))
		if err != nil {
			return nil, nil, err
		}
		if int64(len(raw)) != header.Size {
			return nil, nil, ErrCredentialVaultKey
		}
		var root struct {
			FormatVersion int                        `json:"format_version"`
			TaskID        int64                      `json:"task_id"`
			Tables        map[string]json.RawMessage `json:"tables"`
			DataCounts    map[string]int64           `json:"data_counts"`
		}
		if err := json.Unmarshal(raw, &root); err != nil {
			return nil, nil, ErrCredentialVaultKey
		}
		if !IsTaskArchiveFormatSupported(root.FormatVersion) || root.TaskID <= 0 {
			return nil, nil, ErrCredentialVaultKey
		}
		var rows []map[string]any
		if len(root.Tables["task_credentials"]) > 0 {
			rows, err = decodeArchiveRows(root.Tables["task_credentials"])
			if err != nil {
				return nil, nil, ErrCredentialVaultKey
			}
		}
		snapshot := &TaskArchiveSnapshot{
			FormatVersion: root.FormatVersion,
			TaskID:        root.TaskID,
			Tables:        root.Tables,
			DataCounts:    root.DataCounts,
		}
		return rows, snapshot, nil
	}
}

func coldCredentialRowsFrom(rawRows []map[string]any, expectedTaskID int64, manifestTaskID int64) ([]coldCredentialRow, error) {
	out := make([]coldCredentialRow, 0, len(rawRows))
	for _, row := range rawRows {
		taskID, ok := jsonInt64(row["task_id"])
		if !ok || taskID <= 0 || taskID != expectedTaskID || taskID != manifestTaskID {
			return nil, ErrCredentialVaultKey
		}
		domain, _ := row["domain"].(string)
		username, _ := row["username"].(string)
		origin, _ := row["origin"].(string)
		source, _ := row["source"].(string)
		ciphertext, _ := row["secret_ciphertext"].(string)
		if err := validateColdIdentity(domain, username, origin, source, ciphertext); err != nil {
			return nil, err
		}
		out = append(out, coldCredentialRow{
			TaskID: taskID, Domain: domain, Username: username,
			Origin: origin, Source: source, Ciphertext: ciphertext,
		})
	}
	return out, nil
}

func validateColdIdentity(domain, username, origin, source, ciphertext string) error {
	normDomain, err := normalizeCredentialDomain(domain)
	if err != nil || normDomain != domain {
		return ErrCredentialVaultKey
	}
	normUsername, err := normalizeCredentialUsername(username)
	if err != nil || normUsername != username {
		return ErrCredentialVaultKey
	}
	if (origin != "task" && origin != "common") || (source != "user" && source != "agent") {
		return ErrCredentialVaultKey
	}
	if origin == "common" && source != "user" {
		return ErrCredentialVaultKey
	}
	if ciphertext == "" {
		if origin == "common" {
			return ErrCredentialVaultKey
		}
		return nil
	}
	if !strings.HasPrefix(ciphertext, credentialEnvelopePrefix) || len(ciphertext) > credentialCiphertextMax {
		return ErrCredentialVaultKey
	}
	return nil
}

func decodeDataCount(raw json.RawMessage, table string) (int64, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	var counts map[string]json.RawMessage
	if json.Unmarshal(raw, &counts) != nil {
		return 0, false
	}
	value, ok := counts[table]
	if !ok {
		return 0, false
	}
	var n int64
	if json.Unmarshal(value, &n) != nil {
		return 0, false
	}
	return n, true
}

func (v *CredentialVault) inventoryColdPackages(ctx context.Context) ([]coldPackageRecord, error) {
	if v == nil || v.db == nil {
		return nil, ErrCredentialVaultKey
	}
	if v.dataDir == "" {
		var exists bool
		if err := v.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_archives WHERE archive_path <> '')`).Scan(&exists); err != nil {
			return nil, err
		}
		if exists {
			return nil, ErrCredentialVaultKey
		}
		return nil, nil
	}
	if _, statErr := os.Lstat(filepath.Clean(v.dataDir)); errors.Is(statErr, os.ErrNotExist) {
		var exists bool
		if err := v.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_archives WHERE archive_path <> '')`).Scan(&exists); err != nil {
			return nil, err
		}
		if exists {
			return nil, ErrCredentialVaultKey
		}
		return nil, nil
	} else if statErr != nil {
		return nil, ErrCredentialVaultKey
	}
	f, err := v.openColdFS()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	archives, err := v.coldArchives(ctx)
	if err != nil {
		return nil, err
	}
	purges, err := v.pendingPurges(ctx)
	if err != nil {
		return nil, err
	}
	items := make([]coldPackageRecord, 0, len(archives)+len(purges))
	seenArchives := make(map[int64]bool, len(archives))
	for _, archive := range archives {
		seenArchives[archive.ID] = true
		items = append(items, coldPackageRecord{Archive: archive})
	}
	for _, purge := range purges {
		if seenArchives[purge.ArchiveID] {
			continue
		}
		items = append(items, coldPackageRecord{
			Archive: coldCredentialArchive{
				ID:             purge.ArchiveID,
				TaskID:         purge.TaskID,
				State:          DeleteQueued,
				ArchivePath:    purge.ArchivePath,
				SHA256:         purge.SHA256,
				CompressedSize: purge.CompressedSize,
				DataCounts:     purge.DataCounts,
			},
			PurgeOnly: true,
		})
	}
	out := make([]coldPackageRecord, 0, len(items))
	for _, rec := range items {
		archive := rec.Archive
		if coldArchiveRestoring(archive.State) {
			restored, err := v.taskRestored(ctx, archive.ID, archive.TaskID)
			if err != nil {
				return nil, err
			}
			rec.Restored = restored
		}
		path, exists, err := resolveColdPackagePathFS(f, archive)
		if err != nil {
			return nil, err
		}
		rec.Path = path
		rec.Exists = exists
		if !exists {
			if coldArchiveDeleting(archive.State) {
				out = append(out, rec)
				continue
			}
			if coldArchiveRestoring(archive.State) {
				restored, err := v.taskRestored(ctx, archive.ID, archive.TaskID)
				if err != nil {
					return nil, err
				}
				if restored {
					rec.Restored = true
					out = append(out, rec)
					continue
				}
			}
			return nil, ErrCredentialVaultKey
		}
		info, err := f.Lstat(path)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, ErrCredentialVaultKey
		}
		rawRows, snapshot, err := readColdManifestFS(f, path)
		if err != nil {
			return nil, ErrCredentialVaultKey
		}
		if snapshot.TaskID != archive.TaskID {
			return nil, ErrCredentialVaultKey
		}
		rec.ManifestID = snapshot.TaskID
		if declared, ok := snapshot.DataCounts["task_credentials"]; ok {
			rec.ManifestCount = &declared
			if declared != int64(len(rawRows)) {
				return nil, ErrCredentialVaultKey
			}
		} else if len(rawRows) > 0 {
			return nil, ErrCredentialVaultKey
		}
		if dbCount, ok := decodeDataCount(archive.DataCounts, "task_credentials"); ok {
			if dbCount != int64(len(rawRows)) {
				return nil, ErrCredentialVaultKey
			}
		} else if len(rawRows) > 0 {
			return nil, ErrCredentialVaultKey
		}
		rows, err := coldCredentialRowsFrom(rawRows, archive.TaskID, snapshot.TaskID)
		if err != nil {
			return nil, err
		}
		rec.Rows = rows
		for _, row := range rows {
			if row.Ciphertext != "" {
				rec.EncryptedRows++
			}
		}
		actualSHA, err := fileSHA256FS(f, path)
		if err != nil {
			return nil, err
		}
		allowedSHA := strings.ToLower(strings.TrimSpace(archive.SHA256))
		if allowedSHA == "" {
			return nil, ErrCredentialVaultKey
		}
		if archive.CompressedSize > 0 && info.Size() != archive.CompressedSize {
			return nil, ErrCredentialVaultKey
		}
		if !shaMatches(actualSHA, allowedSHA) {
			return nil, ErrCredentialVaultKey
		}
		out = append(out, rec)
	}
	return out, nil
}

func shaMatches(actual, expected string) bool {
	return strings.EqualFold(strings.TrimSpace(actual), strings.TrimSpace(expected))
}

func fileSHA256FS(f *vaultFS, path string) (string, error) {
	file, err := f.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return "", err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (v *CredentialVault) verifyColdPackages(ctx context.Context) error {
	packages, err := v.inventoryColdPackages(ctx)
	if err != nil {
		return err
	}
	for _, pkg := range packages {
		if !pkg.Exists || pkg.Restored {
			continue
		}
		for _, row := range pkg.Rows {
			if row.Ciphertext == "" {
				continue
			}
			aad := taskCredentialAAD(pkg.Archive.TaskID, row.Domain, row.Username)
			if _, err := openSecret(v.keys.active, aad, row.Ciphertext); err != nil {
				return ErrCredentialKeyMismatch
			}
		}
	}
	return nil
}

func (v *CredentialVault) coldHasEncryptedMaterial(ctx context.Context) (bool, error) {
	packages, err := v.inventoryColdPackages(ctx)
	if err != nil {
		return false, err
	}
	for _, pkg := range packages {
		if pkg.EncryptedRows > 0 {
			return true, nil
		}
	}
	return false, nil
}
