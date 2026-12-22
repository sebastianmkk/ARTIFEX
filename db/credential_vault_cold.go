package db

import (
	"archive/tar"
	"bytes"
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
	"strconv"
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
	PackagePath    string
}

type coldCredentialRow struct {
	Raw        map[string]any
	TaskID     int64
	Domain     string
	Username   string
	Origin     string
	Source     string
	Ciphertext string
}

type coldRotationJournal struct {
	ArchiveID     int64  `json:"archive_id"`
	Path          string `json:"path"`
	Temp          string `json:"temp"`
	OldSHA        string `json:"old_sha"`
	OldOriginal   int64  `json:"old_original"`
	OldCompressed int64  `json:"old_compressed"`
	NewSHA        string `json:"new_sha"`
	NewOriginal   int64  `json:"new_original"`
	NewCompressed int64  `json:"new_compressed"`
}

type coldPackageRecord struct {
	Archive        coldCredentialArchive
	Path           string
	Exists         bool
	ActualSHA      string
	Rows           []coldCredentialRow
	ManifestRaw    []byte
	ManifestID     int64
	ManifestCount  *int64
	EncryptedRows  int
	PendingJournal *coldRotationJournal
	Restored       bool
	PurgeOnly      bool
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

func readColdManifestFS(f *vaultFS, path string) ([]byte, []map[string]any, *TaskArchiveSnapshot, error) {
	file, err := f.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	defer file.Close()
	decoder, err := zstd.NewReader(file)
	if err != nil {
		return nil, nil, nil, err
	}
	defer decoder.Close()
	reader := tar.NewReader(decoder)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil, nil, nil, ErrCredentialVaultKey
		}
		if err != nil {
			return nil, nil, nil, err
		}
		name := filepath.ToSlash(filepath.Clean(header.Name))
		if name != "manifest.json" {
			continue
		}
		if header.Size < 0 || header.Size > 256<<20 {
			return nil, nil, nil, ErrCredentialVaultKey
		}
		raw, err := io.ReadAll(io.LimitReader(reader, header.Size))
		if err != nil {
			return nil, nil, nil, err
		}
		if int64(len(raw)) != header.Size {
			return nil, nil, nil, ErrCredentialVaultKey
		}
		var root struct {
			FormatVersion int                        `json:"format_version"`
			TaskID        int64                      `json:"task_id"`
			Tables        map[string]json.RawMessage `json:"tables"`
			DataCounts    map[string]int64           `json:"data_counts"`
		}
		if err := json.Unmarshal(raw, &root); err != nil {
			return nil, nil, nil, ErrCredentialVaultKey
		}
		if !IsTaskArchiveFormatSupported(root.FormatVersion) || root.TaskID <= 0 {
			return nil, nil, nil, ErrCredentialVaultKey
		}
		var rows []map[string]any
		if len(root.Tables["task_credentials"]) > 0 {
			rows, err = decodeArchiveRows(root.Tables["task_credentials"])
			if err != nil {
				return nil, nil, nil, ErrCredentialVaultKey
			}
		}
		snapshot := &TaskArchiveSnapshot{
			FormatVersion: root.FormatVersion,
			TaskID:        root.TaskID,
			Tables:        root.Tables,
			DataCounts:    root.DataCounts,
		}
		return raw, rows, snapshot, nil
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
			Raw: row, TaskID: taskID, Domain: domain, Username: username,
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

func (v *CredentialVault) readColdJournal(f *vaultFS, archiveID int64) (*coldRotationJournal, bool, error) {
	path := v.rotationJournalPath(archiveID)
	info, err := f.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false, ErrCredentialVaultKey
	}
	raw, err := f.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	var j coldRotationJournal
	if err := json.Unmarshal(raw, &j); err != nil || j.ArchiveID != archiveID || j.Path == "" || j.Temp == "" {
		return nil, false, ErrCredentialVaultKey
	}
	if !pathUnderDir(filepath.Join(f.dir, "archives", "tasks"), j.Path) {
		return nil, false, ErrCredentialVaultKey
	}
	if filepath.Dir(j.Temp) != filepath.Dir(j.Path) || !strings.HasPrefix(filepath.Base(j.Temp), "."+filepath.Base(j.Path)+".rotating-") {
		return nil, false, ErrCredentialVaultKey
	}
	return &j, true, nil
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
		journal, hasJournal, err := v.readColdJournal(f, archive.ID)
		if err != nil {
			return nil, err
		}
		if hasJournal {
			journalPath := filepath.Clean(journal.Path)
			stagedPath := filepath.Clean(fmt.Sprintf("%s.deleting-%d", archive.ArchivePath, archive.ID))
			if journalPath != filepath.Clean(archive.ArchivePath) && journalPath != stagedPath {
				return nil, ErrCredentialVaultKey
			}
			rec.PendingJournal = journal
		}
		manifestRaw, rawRows, snapshot, err := readColdManifestFS(f, path)
		if err != nil {
			return nil, ErrCredentialVaultKey
		}
		if snapshot.TaskID != archive.TaskID {
			return nil, ErrCredentialVaultKey
		}
		rec.ManifestRaw = manifestRaw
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
		if hasJournal {
			oldMatch := shaMatches(actualSHA, journal.OldSHA) && info.Size() == journal.OldCompressed
			newMatch := shaMatches(actualSHA, journal.NewSHA) && info.Size() == journal.NewCompressed
			if (!oldMatch && !newMatch) ||
				(!shaMatches(allowedSHA, journal.OldSHA) && !shaMatches(allowedSHA, journal.NewSHA)) {
				return nil, ErrCredentialVaultKey
			}
		} else {
			if archive.CompressedSize > 0 && info.Size() != archive.CompressedSize {
				return nil, ErrCredentialVaultKey
			}
			if !shaMatches(actualSHA, allowedSHA) {
				return nil, ErrCredentialVaultKey
			}
		}
		rec.ActualSHA = actualSHA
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

func (v *CredentialVault) verifyColdPackages(ctx context.Context, allowPrevious bool) error {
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
			var openErr error
			if allowPrevious {
				_, openErr = v.keys.open(aad, row.Ciphertext)
			} else {
				_, openErr = openSecret(v.keys.active, aad, row.Ciphertext)
			}
			if openErr != nil {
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

func (v *CredentialVault) rotateColdPackages(ctx context.Context, stats *CredentialRotationStats) error {
	packages, err := v.inventoryColdPackages(ctx)
	if err != nil {
		return err
	}
	for _, pkg := range packages {
		if !pkg.Exists || pkg.Restored || pkg.PurgeOnly {
			continue
		}
		if err := v.rotateColdPackage(ctx, pkg, stats); err != nil {
			return err
		}
	}
	return nil
}

func (v *CredentialVault) rotateColdPackage(ctx context.Context, pkg coldPackageRecord, stats *CredentialRotationStats) error {
	rows := pkg.Rows
	changed := false
	for i := range rows {
		row := &rows[i]
		if row.Ciphertext == "" {
			continue
		}
		stats.TotalEncrypted++
		aad := taskCredentialAAD(row.TaskID, row.Domain, row.Username)
		if _, err := openSecret(v.keys.active, aad, row.Ciphertext); err == nil {
			stats.AlreadyActive++
			continue
		}
		var plaintext []byte
		if len(v.keys.previous) == 0 {
			return ErrCredentialKeyMismatch
		}
		plaintext, err := openSecret(v.keys.previous, aad, row.Ciphertext)
		if err != nil {
			return ErrCredentialKeyMismatch
		}
		sealed, err := sealSecret(v.keys.active, aad, plaintext)
		if err != nil {
			return err
		}
		row.Raw["secret_ciphertext"] = sealed
		row.Ciphertext = sealed
		stats.TaskRotated++
		changed = true
	}
	if !changed {
		return nil
	}
	updatedRowsRaw, err := json.Marshal(func() []map[string]any {
		out := make([]map[string]any, len(rows))
		for i := range rows {
			out[i] = rows[i].Raw
		}
		return out
	}())
	if err != nil {
		return err
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(pkg.ManifestRaw, &root); err != nil {
		return ErrCredentialVaultKey
	}
	var tables map[string]json.RawMessage
	if err := json.Unmarshal(root["tables"], &tables); err != nil {
		return ErrCredentialVaultKey
	}
	tables["task_credentials"] = updatedRowsRaw
	tablesRaw, err := json.Marshal(tables)
	if err != nil {
		return err
	}
	root["tables"] = tablesRaw
	newManifest, err := json.Marshal(root)
	if err != nil {
		return err
	}
	return v.replaceColdPackage(ctx, pkg, newManifest)
}

func (v *CredentialVault) replaceColdPackage(ctx context.Context, pkg coldPackageRecord, newManifest []byte) error {
	f, err := v.openColdFS()
	if err != nil {
		return err
	}
	defer f.Close()
	archive := pkg.Archive
	path := pkg.Path
	if path == "" {
		return ErrCredentialVaultKey
	}
	info, err := f.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return ErrCredentialVaultKey
	}
	pendingJournal := pkg.PendingJournal
	if pendingJournal == nil {
		readJournal, hasJournal, err := v.readColdJournal(f, archive.ID)
		if err != nil {
			return err
		}
		if hasJournal {
			pendingJournal = readJournal
		}
	}
	if pendingJournal != nil {
		journalPath := filepath.Clean(pendingJournal.Path)
		stagedPath := filepath.Clean(fmt.Sprintf("%s.deleting-%d", archive.ArchivePath, archive.ID))
		if journalPath != filepath.Clean(archive.ArchivePath) && journalPath != stagedPath {
			return ErrCredentialVaultKey
		}
	}
	actualSHA, err := fileSHA256FS(f, path)
	if err != nil {
		return err
	}
	allowedSHA := strings.ToLower(strings.TrimSpace(archive.SHA256))
	if pendingJournal != nil {
		oldMatch := shaMatches(actualSHA, pendingJournal.OldSHA) && info.Size() == pendingJournal.OldCompressed
		newMatch := shaMatches(actualSHA, pendingJournal.NewSHA) && info.Size() == pendingJournal.NewCompressed
		if (!oldMatch && !newMatch) ||
			(allowedSHA != "" && !shaMatches(allowedSHA, pendingJournal.OldSHA) && !shaMatches(allowedSHA, pendingJournal.NewSHA)) {
			return ErrCredentialVaultKey
		}
	} else {
		if archive.CompressedSize > 0 && info.Size() != archive.CompressedSize {
			return ErrCredentialVaultKey
		}
		if !shaMatches(actualSHA, allowedSHA) {
			return ErrCredentialVaultKey
		}
	}
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	newSHAExpected := strings.ToLower(strings.TrimSpace(actualSHA))
	temp, err := f.tempPath(dir, "."+base+".rotating-")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Remove(temp)
		}
	}()
	source, err := f.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	decoder, err := zstd.NewReader(source)
	if err != nil {
		_ = source.Close()
		return err
	}
	out, err := f.OpenFile(temp, os.O_WRONLY, 0o600)
	if err != nil {
		decoder.Close()
		_ = source.Close()
		return err
	}
	if err := out.Chmod(0o600); err != nil {
		_ = out.Close()
		decoder.Close()
		_ = source.Close()
		return err
	}
	reader := tar.NewReader(decoder)
	hasher := sha256.New()
	multi := io.MultiWriter(out, hasher)
	encoder, err := zstd.NewWriter(multi,
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(10)),
		zstd.WithEncoderCRC(true),
	)
	if err != nil {
		_ = out.Close()
		decoder.Close()
		_ = source.Close()
		return err
	}
	writer := tar.NewWriter(encoder)
	replaced := false
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = writer.Close()
			_ = encoder.Close()
			_ = out.Close()
			decoder.Close()
			_ = source.Close()
			return err
		}
		outHeader := *header
		var payload io.Reader = reader
		if filepath.ToSlash(filepath.Clean(header.Name)) == "manifest.json" {
			content := newManifest
			outHeader.Size = int64(len(content))
			payload = bytes.NewReader(content)
			replaced = true
		}
		if err := writer.WriteHeader(&outHeader); err != nil {
			_ = writer.Close()
			_ = encoder.Close()
			_ = out.Close()
			decoder.Close()
			_ = source.Close()
			return err
		}
		if _, err := io.Copy(writer, payload); err != nil {
			_ = writer.Close()
			_ = encoder.Close()
			_ = out.Close()
			decoder.Close()
			_ = source.Close()
			return err
		}
	}
	if !replaced {
		_ = writer.Close()
		_ = encoder.Close()
		_ = out.Close()
		decoder.Close()
		_ = source.Close()
		return ErrCredentialVaultKey
	}
	if err := writer.Close(); err != nil {
		_ = encoder.Close()
		_ = out.Close()
		decoder.Close()
		_ = source.Close()
		return err
	}
	if err := encoder.Close(); err != nil {
		_ = out.Close()
		decoder.Close()
		_ = source.Close()
		return err
	}
	decoder.Close()
	_ = source.Close()
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	newInfo, err := f.Lstat(temp)
	if err != nil {
		return err
	}
	newSHAExpected = hex.EncodeToString(hasher.Sum(nil))
	newOriginal := archive.OriginalSize + int64(len(newManifest)) - int64(len(pkg.ManifestRaw))
	journal := coldRotationJournal{
		ArchiveID: archive.ID, Path: path, Temp: temp,
		OldSHA: actualSHA, OldOriginal: archive.OriginalSize, OldCompressed: info.Size(),
		NewSHA: newSHAExpected, NewOriginal: newOriginal, NewCompressed: newInfo.Size(),
	}
	if err := v.writeRotationJournalFS(f, journal); err != nil {
		return err
	}
	if err := f.Rename(temp, path); err != nil {
		return err
	}
	cleanup = false
	dbSHA := allowedSHA
	if dbSHA == "" {
		dbSHA = actualSHA
	}
	res, err := v.db.ExecContext(ctx, `UPDATE task_archives SET sha256=$2, original_size=$3, compressed_size=$4
WHERE id=$1 AND archive_path=$5 AND sha256=$6`, archive.ID, newSHAExpected, newOriginal, newInfo.Size(), archive.ArchivePath, dbSHA)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrTaskArchiveState
	}
	return v.removeRotationJournalFS(f, archive.ID)
}

func (v *CredentialVault) rotationJournalPath(id int64) string {
	return filepath.Join(v.dataDir, credentialKeyDirName, fmt.Sprintf("rotation-%d.json", id))
}

func (v *CredentialVault) writeRotationJournalFS(f *vaultFS, j coldRotationJournal) error {
	dir := filepath.Join(f.dir, credentialKeyDirName)
	if err := f.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkCredentialKeyDir(dir); err != nil {
		return err
	}
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	path := v.rotationJournalPath(j.ArchiveID)
	tmp, err := f.tempPath(dir, ".rotation-")
	if err != nil {
		return err
	}
	file, err := f.OpenFile(tmp, os.O_WRONLY, 0o600)
	if err != nil {
		_ = f.Remove(tmp)
		return err
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		_ = f.Remove(tmp)
		return err
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		_ = f.Remove(tmp)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = f.Remove(tmp)
		return err
	}
	if err := file.Close(); err != nil {
		_ = f.Remove(tmp)
		return err
	}
	if err := f.Rename(tmp, path); err != nil {
		_ = f.Remove(tmp)
		return err
	}
	return nil
}

func (v *CredentialVault) removeRotationJournalFS(f *vaultFS, id int64) error {
	path := v.rotationJournalPath(id)
	if err := f.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (v *CredentialVault) recoverRotationJournals(ctx context.Context) error {
	if v == nil || v.db == nil || v.dataDir == "" {
		return nil
	}
	f, err := v.openColdFS()
	if err != nil {
		return err
	}
	defer f.Close()
	dir := filepath.Join(f.dir, credentialKeyDirName)
	entries, err := f.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "rotation-") || !strings.HasSuffix(name, ".json") || entry.IsDir() {
			continue
		}
		idText := strings.TrimSuffix(strings.TrimPrefix(name, "rotation-"), ".json")
		archiveID, err := strconv.ParseInt(idText, 10, 64)
		if err != nil || archiveID <= 0 {
			return ErrCredentialVaultKey
		}
		journal, ok, err := v.readColdJournal(f, archiveID)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		var exists bool
		if err := v.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_archives WHERE id=$1)`, archiveID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if journal.Temp != "" {
				_ = f.Remove(journal.Temp)
			}
			_ = v.removeRotationJournalFS(f, archiveID)
			continue
		}
		var archivePath string
		if err := v.db.QueryRowContext(ctx, `SELECT archive_path FROM task_archives WHERE id=$1`, archiveID).Scan(&archivePath); err != nil {
			return err
		}
		stagedPath := fmt.Sprintf("%s.deleting-%d", archivePath, archiveID)
		if journal.Path != archivePath && journal.Path != stagedPath {
			return ErrCredentialVaultKey
		}
		info, statErr := f.Lstat(journal.Path)
		if errors.Is(statErr, os.ErrNotExist) {
			var state string
			if err := v.db.QueryRowContext(ctx, `SELECT state FROM task_archives WHERE id=$1`, archiveID).Scan(&state); err != nil {
				return err
			}
			if coldArchiveDeleting(state) {
				if journal.Temp != "" {
					_ = f.Remove(journal.Temp)
				}
				_ = v.removeRotationJournalFS(f, archiveID)
				continue
			}
			return ErrCredentialVaultKey
		}
		if statErr != nil {
			return statErr
		}
		sha, err := fileSHA256FS(f, journal.Path)
		if err != nil {
			return err
		}
		updatedSHA := false
		switch {
		case shaMatches(sha, journal.NewSHA) && info.Size() == journal.NewCompressed:
			updatedSHA = true
		case shaMatches(sha, journal.OldSHA) && info.Size() == journal.OldCompressed:
			// Journal written before rename: finish the rename from the owned
			// temp package if it is complete and matches the recorded digest.
			tempInfo, tempErr := f.Lstat(journal.Temp)
			if errors.Is(tempErr, os.ErrNotExist) {
				return ErrCredentialVaultKey
			}
			if tempErr != nil || tempInfo.Mode()&os.ModeSymlink != 0 || !tempInfo.Mode().IsRegular() ||
				tempInfo.Size() != journal.NewCompressed {
				return ErrCredentialVaultKey
			}
			tempSHA, err := fileSHA256FS(f, journal.Temp)
			if err != nil || !shaMatches(tempSHA, journal.NewSHA) {
				return ErrCredentialVaultKey
			}
			if err := f.Rename(journal.Temp, journal.Path); err != nil {
				return err
			}
			updatedSHA = true
		default:
			return ErrCredentialVaultKey
		}
		if updatedSHA {
			res, err := v.db.ExecContext(ctx, `UPDATE task_archives SET sha256=$2, original_size=$3, compressed_size=$4
WHERE id=$1 AND archive_path=$5 AND (sha256=$6 OR sha256=$2)`, archiveID, journal.NewSHA, journal.NewOriginal, journal.NewCompressed, archivePath, journal.OldSHA)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return ErrTaskArchiveState
			}
		}
		if journal.Temp != "" && journal.Temp != journal.Path {
			if err := f.Remove(journal.Temp); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err := v.removeRotationJournalFS(f, archiveID); err != nil {
			return err
		}
	}
	return v.reconcileColdTempFiles(ctx, f)
}

func ownedColdTempBase(base string) bool {
	if !strings.HasPrefix(base, "task-") {
		return false
	}
	if strings.HasSuffix(base, ".tar.zst") {
		return true
	}
	idx := strings.LastIndex(base, ".deleting-")
	if idx <= 0 || !strings.HasSuffix(base[:idx], ".tar.zst") {
		return false
	}
	suffix := base[idx+len(".deleting-"):]
	if suffix == "" {
		return false
	}
	for _, r := range suffix {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// reconcileColdTempFiles removes owned rotation temp files left before a
// journal was written. Only exact `.<archive-base>.rotating-*` names under the
// managed archive directory are touched, and temps still referenced by an
// existing rotation journal are preserved.
func (v *CredentialVault) reconcileColdTempFiles(ctx context.Context, f *vaultFS) error {
	root := filepath.Join(f.dir, "archives", "tasks")
	entries, err := f.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	protected, err := v.rotationJournalTemps(f)
	if err != nil {
		return err
	}
	archives, err := v.coldArchives(ctx)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, ".") || !strings.Contains(name, ".rotating-") {
			continue
		}
		base := strings.TrimPrefix(name, ".")
		idx := strings.Index(base, ".rotating-")
		if idx <= 0 {
			continue
		}
		base = base[:idx]
		owned := false
		for _, archive := range archives {
			archiveBase := filepath.Base(archive.ArchivePath)
			if base == archiveBase || base == archiveBase+fmt.Sprintf(".deleting-%d", archive.ID) {
				owned = true
				break
			}
		}
		if !owned {
			// Named like an owned task archive package even when its row is gone.
			owned = ownedColdTempBase(base)
		}
		if !owned {
			continue
		}
		full := filepath.Join(root, name)
		if protected[filepath.Clean(full)] {
			continue
		}
		info, err := f.Lstat(full)
		if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := f.Remove(full); err != nil {
			return err
		}
	}
	return nil
}

func (v *CredentialVault) purgeColdRemnantsForArchive(ctx context.Context, archiveID int64, archivePath string) error {
	f, err := v.openColdFS()
	if err != nil {
		return err
	}
	defer f.Close()
	root := filepath.Join(f.dir, "archives", "tasks")
	if !pathUnderDir(root, archivePath) {
		return ErrCredentialVaultKey
	}
	entries, err := f.ReadDir(filepath.Dir(archivePath))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	base := filepath.Base(archivePath)
	stagedName := base + fmt.Sprintf(".deleting-%d", archiveID)
	prefix := "." + base + ".rotating-"
	stagedPrefix := "." + stagedName + ".rotating-"
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) && !strings.HasPrefix(name, stagedPrefix) &&
			name != stagedName && name != stagedName+".recovery" {
			continue
		}
		full := filepath.Join(filepath.Dir(archivePath), name)
		info, err := f.Lstat(full)
		if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if err := f.Remove(full); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return v.clearRotationJournalFS(f, archiveID)
}

// PurgeColdRemnants removes owned rotation/delete remnants for one archive.
// Callers must hold the archive worker lock when mutating shared state.
func (v *CredentialVault) PurgeColdRemnants(ctx context.Context, archiveID int64, archivePath string) error {
	if v == nil || v.dataDir == "" {
		return nil
	}
	return v.purgeColdRemnantsForArchive(ctx, archiveID, archivePath)
}
