package db

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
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

func (v *CredentialVault) coldArchives(ctx context.Context) ([]coldCredentialArchive, error) {
	rows, err := v.db.QueryContext(ctx, `SELECT id, task_id, state, archive_path, COALESCE(sha256,''), original_size, compressed_size
FROM task_archives
WHERE archive_path <> ''
  AND data_counts->>'task_credentials' ~ '^[0-9]+$'
  AND (data_counts->>'task_credentials')::bigint > 0
ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []coldCredentialArchive
	for rows.Next() {
		var a coldCredentialArchive
		if err := rows.Scan(&a.ID, &a.TaskID, &a.State, &a.ArchivePath, &a.SHA256, &a.OriginalSize, &a.CompressedSize); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		path, err := resolveColdPackagePath(out[i])
		if err != nil {
			return nil, err
		}
		out[i].PackagePath = path
	}
	return out, nil
}

func coldArchiveDeleting(state string) bool {
	return state == DeleteQueued || state == Deleting || state == DeleteFailed
}

func resolveColdPackagePath(a coldCredentialArchive) (string, error) {
	if a.ArchivePath == "" {
		return "", nil
	}
	if _, err := os.Lstat(a.ArchivePath); err == nil {
		return a.ArchivePath, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	staged := fmt.Sprintf("%s.deleting-%d", a.ArchivePath, a.ID)
	if _, err := os.Lstat(staged); err == nil {
		return staged, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return "", nil
}

func readColdManifest(path string) ([]byte, []map[string]any, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, 0, err
	}
	defer file.Close()
	decoder, err := zstd.NewReader(file)
	if err != nil {
		return nil, nil, 0, err
	}
	defer decoder.Close()
	reader := tar.NewReader(decoder)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil, nil, 0, ErrCredentialVaultKey
		}
		if err != nil {
			return nil, nil, 0, err
		}
		name := filepath.ToSlash(filepath.Clean(header.Name))
		if name != "manifest.json" {
			continue
		}
		if header.Size < 0 || header.Size > 256<<20 {
			return nil, nil, 0, ErrCredentialVaultKey
		}
		raw, err := io.ReadAll(io.LimitReader(reader, header.Size))
		if err != nil {
			return nil, nil, 0, err
		}
		if int64(len(raw)) != header.Size {
			return nil, nil, 0, ErrCredentialVaultKey
		}
		var root struct {
			FormatVersion int                        `json:"format_version"`
			TaskID        int64                      `json:"task_id"`
			Tables        map[string]json.RawMessage `json:"tables"`
		}
		if err := json.Unmarshal(raw, &root); err != nil {
			return nil, nil, 0, ErrCredentialVaultKey
		}
		if !IsTaskArchiveFormatSupported(root.FormatVersion) || root.TaskID <= 0 {
			return nil, nil, 0, ErrCredentialVaultKey
		}
		var rows []map[string]any
		if len(root.Tables["task_credentials"]) > 0 {
			rows, err = decodeArchiveRows(root.Tables["task_credentials"])
			if err != nil {
				return nil, nil, 0, ErrCredentialVaultKey
			}
		}
		return raw, rows, root.TaskID, nil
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

func (v *CredentialVault) verifyColdPackages(ctx context.Context, allowPrevious bool) error {
	archives, err := v.coldArchives(ctx)
	if err != nil {
		return err
	}
	for _, archive := range archives {
		if archive.PackagePath == "" {
			if coldArchiveDeleting(archive.State) {
				continue
			}
			return ErrCredentialVaultKey
		}
		_, rawRows, manifestTaskID, err := readColdManifest(archive.PackagePath)
		if err != nil {
			return ErrCredentialVaultKey
		}
		rows, err := coldCredentialRowsFrom(rawRows, archive.TaskID, manifestTaskID)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if row.Ciphertext == "" {
				continue
			}
			aad := taskCredentialAAD(archive.TaskID, row.Domain, row.Username)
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

func (v *CredentialVault) rotateColdPackages(ctx context.Context, stats *CredentialRotationStats) error {
	archives, err := v.coldArchives(ctx)
	if err != nil {
		return err
	}
	for _, archive := range archives {
		if err := v.rotateColdPackage(ctx, archive, stats); err != nil {
			return err
		}
	}
	return nil
}

func (v *CredentialVault) rotateColdPackage(ctx context.Context, archive coldCredentialArchive, stats *CredentialRotationStats) error {
	if archive.PackagePath == "" {
		if coldArchiveDeleting(archive.State) {
			return nil
		}
		return ErrCredentialVaultKey
	}
	manifestRaw, rawRows, manifestTaskID, err := readColdManifest(archive.PackagePath)
	if err != nil {
		return ErrCredentialVaultKey
	}
	rows, err := coldCredentialRowsFrom(rawRows, archive.TaskID, manifestTaskID)
	if err != nil {
		return err
	}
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
		plaintext, err = openSecret(v.keys.previous, aad, row.Ciphertext)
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
	if err := json.Unmarshal(manifestRaw, &root); err != nil {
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
	return v.replaceColdPackage(ctx, archive, manifestRaw, newManifest)
}

func (v *CredentialVault) replaceColdPackage(ctx context.Context, archive coldCredentialArchive, oldManifest, newManifest []byte) error {
	source, err := os.Open(archive.PackagePath)
	if err != nil {
		return err
	}
	defer source.Close()
	dir := filepath.Dir(archive.PackagePath)
	base := filepath.Base(archive.PackagePath)
	temp, err := os.CreateTemp(dir, "."+base+".rotating-*")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	cleanup := true
	defer func() {
		_ = temp.Close()
		if cleanup {
			_ = os.Remove(tempName)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		return err
	}
	decoder, err := zstd.NewReader(source)
	if err != nil {
		return err
	}
	defer decoder.Close()
	reader := tar.NewReader(decoder)
	hasher := sha256.New()
	multi := io.MultiWriter(temp, hasher)
	encoder, err := zstd.NewWriter(multi,
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(10)),
		zstd.WithEncoderCRC(true),
	)
	if err != nil {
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
			return err
		}
		out := *header
		var payload io.Reader = reader
		if filepath.ToSlash(filepath.Clean(header.Name)) == "manifest.json" {
			content := newManifest
			out.Size = int64(len(content))
			payload = bytes.NewReader(content)
			replaced = true
		}
		if err := writer.WriteHeader(&out); err != nil {
			_ = writer.Close()
			_ = encoder.Close()
			return err
		}
		if _, err := io.Copy(writer, payload); err != nil {
			_ = writer.Close()
			_ = encoder.Close()
			return err
		}
	}
	if !replaced {
		_ = writer.Close()
		_ = encoder.Close()
		return ErrCredentialVaultKey
	}
	if err := writer.Close(); err != nil {
		_ = encoder.Close()
		return err
	}
	if err := encoder.Close(); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	info, err := os.Stat(tempName)
	if err != nil {
		return err
	}
	newSHA := hex.EncodeToString(hasher.Sum(nil))
	newOriginal := archive.OriginalSize + int64(len(newManifest)-len(oldManifest))
	journal := coldRotationJournal{
		ArchiveID: archive.ID, Path: archive.PackagePath, Temp: tempName,
		OldSHA: archive.SHA256, OldOriginal: archive.OriginalSize, OldCompressed: archive.CompressedSize,
		NewSHA: newSHA, NewOriginal: newOriginal, NewCompressed: info.Size(),
	}
	if err := v.writeRotationJournal(journal); err != nil {
		return err
	}
	if err := os.Rename(tempName, archive.PackagePath); err != nil {
		return err
	}
	cleanup = false
	res, err := v.db.ExecContext(ctx, `UPDATE task_archives SET sha256=$2, original_size=$3, compressed_size=$4
WHERE id=$1 AND sha256=$5 AND archive_path=$6`, archive.ID, newSHA, newOriginal, info.Size(), archive.SHA256, archive.ArchivePath)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrTaskArchiveState
	}
	return v.removeRotationJournal(archive.ID)
}

func (v *CredentialVault) rotationJournalPath(id int64) string {
	return filepath.Join(v.dataDir, credentialKeyDirName, fmt.Sprintf("rotation-%d.json", id))
}

func (v *CredentialVault) writeRotationJournal(j coldRotationJournal) error {
	if v.dataDir == "" {
		return ErrCredentialVaultKey
	}
	dir := filepath.Join(v.dataDir, credentialKeyDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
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
	tmp, err := os.CreateTemp(dir, ".rotation-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

func (v *CredentialVault) removeRotationJournal(id int64) error {
	path := v.rotationJournalPath(id)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (v *CredentialVault) recoverRotationJournals(ctx context.Context) error {
	if v == nil || v.db == nil || v.dataDir == "" {
		return nil
	}
	dir := filepath.Join(v.dataDir, credentialKeyDirName)
	entries, err := os.ReadDir(dir)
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
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		var j coldRotationJournal
		if err := json.Unmarshal(raw, &j); err != nil {
			return ErrCredentialVaultKey
		}
		if j.ArchiveID <= 0 || j.Path == "" {
			return ErrCredentialVaultKey
		}
		if j.Temp != "" && filepath.Dir(j.Temp) != filepath.Dir(j.Path) {
			return ErrCredentialVaultKey
		}
		stat, statErr := os.Stat(j.Path)
		if errors.Is(statErr, os.ErrNotExist) {
			var exists bool
			if err := v.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_archives WHERE id=$1)`, j.ArchiveID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				_ = v.removeRotationJournal(j.ArchiveID)
				if j.Temp != "" {
					_ = os.Remove(j.Temp)
				}
				continue
			}
			return ErrCredentialVaultKey
		}
		if statErr != nil {
			return statErr
		}
		sha, err := fileSHA256(j.Path)
		if err != nil {
			return err
		}
		switch {
		case sha == j.NewSHA && stat.Size() == j.NewCompressed:
			_, err := v.db.ExecContext(ctx, `UPDATE task_archives SET sha256=$2, original_size=$3, compressed_size=$4
WHERE id=$1 AND (sha256=$5 OR sha256=$6)`, j.ArchiveID, j.NewSHA, j.NewOriginal, j.NewCompressed, j.OldSHA, j.NewSHA)
			if err != nil {
				return err
			}
		case sha == j.OldSHA && stat.Size() == j.OldCompressed:
		default:
			return ErrCredentialVaultKey
		}
		if j.Temp != "" && j.Temp != j.Path {
			_ = os.Remove(j.Temp)
		}
		if err := v.removeRotationJournal(j.ArchiveID); err != nil {
			return err
		}
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
