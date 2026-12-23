package db

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", os.Getpid())
	}
	return hex.EncodeToString(b)
}

// vaultFS pins the configured data directory with os.Root so archive and key
// journal paths cannot escape through symlinked ancestors.
type vaultFS struct {
	root *os.Root
	dir  string
}

func openVaultFS(dir string) (*vaultFS, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, ErrCredentialVaultKey
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, ErrCredentialVaultKey
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	pinned, err := root.Stat(".")
	if err != nil || !os.SameFile(info, pinned) {
		_ = root.Close()
		return nil, ErrCredentialVaultKey
	}
	return &vaultFS{root: root, dir: abs}, nil
}

func (f *vaultFS) Close() error { return f.root.Close() }

func (f *vaultFS) relative(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(f.dir, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", ErrCredentialVaultKey
	}
	current := "."
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		info, err := f.root.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", ErrCredentialVaultKey
		}
	}
	return rel, nil
}

func (f *vaultFS) check(paths ...string) error {
	for _, p := range paths {
		if _, err := f.relative(p); err != nil {
			return err
		}
	}
	return nil
}

func (f *vaultFS) Lstat(path string) (os.FileInfo, error) {
	rel, err := f.relative(path)
	if err != nil {
		return nil, err
	}
	return f.root.Lstat(rel)
}

func (f *vaultFS) ReadFile(path string) ([]byte, error) {
	rel, err := f.relative(path)
	if err != nil {
		return nil, err
	}
	return f.root.ReadFile(rel)
}

func (f *vaultFS) ReadDir(path string) ([]os.DirEntry, error) {
	rel, err := f.relative(path)
	if err != nil {
		return nil, err
	}
	return fs.ReadDir(f.root.FS(), rel)
}

func (f *vaultFS) OpenFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	rel, err := f.relative(path)
	if err != nil {
		return nil, err
	}
	return f.root.OpenFile(rel, flag, perm)
}

func (f *vaultFS) OpenRoot(path string) (*os.Root, error) {
	rel, err := f.relative(path)
	if err != nil {
		return nil, err
	}
	return f.root.OpenRoot(rel)
}

func (f *vaultFS) MkdirAll(path string, perm os.FileMode) error {
	rel, err := f.relative(path)
	if err != nil {
		return err
	}
	return f.root.MkdirAll(rel, perm)
}

func (f *vaultFS) Rename(oldPath, newPath string) error {
	oldRel, err := f.relative(oldPath)
	if err != nil {
		return err
	}
	newRel, err := f.relative(newPath)
	if err != nil {
		return err
	}
	return f.root.Rename(oldRel, newRel)
}

func (f *vaultFS) Link(oldPath, newPath string) error {
	oldRel, err := f.relative(oldPath)
	if err != nil {
		return err
	}
	newRel, err := f.relative(newPath)
	if err != nil {
		return err
	}
	return f.root.Link(oldRel, newRel)
}

func (f *vaultFS) Remove(path string) error {
	rel, err := f.relative(path)
	if err != nil {
		return err
	}
	return f.root.Remove(rel)
}

func (f *vaultFS) RemoveAll(path string) error {
	rel, err := f.relative(path)
	if err != nil {
		return err
	}
	if rel == "." {
		return fmt.Errorf("refuse to remove data root")
	}
	return f.root.RemoveAll(rel)
}

func (f *vaultFS) tempPath(dir, prefix string) (string, error) {
	for i := 0; i < 16; i++ {
		name := prefix + randomHex(8)
		path := filepath.Join(dir, name)
		file, err := f.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if err := file.Close(); err != nil {
			return "", err
		}
		return path, nil
	}
	return "", fmt.Errorf("could not allocate temporary vault file")
}
