package db

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialKeyFilePermissionsAndAliasesFailClosed(t *testing.T) {
	d := openFreshVaultDB(t)
	key := base64.StdEncoding.EncodeToString(make([]byte, CredentialKeySize))
	emptyEnv := func(string) string { return "" }

	insecure := t.TempDir()
	keyDir := filepath.Join(insecure, "keys")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(keyDir, "secret.key")
	if err := os.WriteFile(keyPath, []byte(key+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := initCredentialVault(insecure, d, emptyEnv); !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("insecure key file mode accepted: %v", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := initCredentialVault(insecure, d, emptyEnv); err != nil {
		t.Fatalf("secure synthetic key file rejected: %v", err)
	}

	symlinked := t.TempDir()
	if err := os.MkdirAll(filepath.Join(symlinked, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "synthetic-secret.key")
	if err := os.WriteFile(target, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(symlinked, "keys", "secret.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := initCredentialVault(symlinked, d, emptyEnv); !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("symlinked key file accepted: %v", err)
	}

	dirAlias := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.key"), []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dirAlias, "keys")); err != nil {
		t.Fatal(err)
	}
	if _, err := initCredentialVault(dirAlias, d, emptyEnv); !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("symlinked key directory accepted: %v", err)
	}
}
