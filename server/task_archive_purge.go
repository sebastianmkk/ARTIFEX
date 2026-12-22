package server

import (
	"errors"
	"fmt"
	"os"

	pgdb "github.com/sebastian93921/artifex/db"
	"github.com/sebastian93921/artifex/locale"
)

var removeTaskArchiveFile = func(f *taskArchiveFS, path string) error {
	return f.Remove(path)
}

func removeTaskArchivePackageConfirmed(f *taskArchiveFS, path string) error {
	if err := removeTaskArchiveFile(f, path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if _, err := f.Lstat(path); err == nil {
		return locale.NewError("archive package is still present after removal")
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func removeOwnedArchiveFileConfirmed(f *taskArchiveFS, path string) error {
	info, err := f.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return locale.NewError("archive purge path is not a regular file")
	}
	return removeTaskArchivePackageConfirmed(f, path)
}

// confirmTaskArchivePurge removes every owned remnant of a committed final
// deletion before clearing the durable pending-purge row. Failures leave the
// row in place for the worker loop and startup recovery to retry.
func (s *Server) confirmTaskArchivePurge(purge *pgdb.TaskArchivePurge) error {
	if purge == nil {
		return nil
	}
	if err := validateArchivePath(s.m.dir, purge.ArchivePath); err != nil {
		return err
	}
	f, err := openTaskArchiveFS(s.m.dir)
	if err != nil {
		return err
	}
	defer f.Close()
	staged := purge.ArchivePath + fmt.Sprintf(".deleting-%d", purge.ArchiveID)
	recovery := staged + ".recovery"
	for _, path := range []string{staged, purge.ArchivePath, recovery} {
		if err := removeOwnedArchiveFileConfirmed(f, path); err != nil {
			return err
		}
	}
	if err := purgeTaskArchiveOwnedRemnants(f, purge.ArchivePath, purge.ArchiveID); err != nil {
		return err
	}
	if err := pgdb.ClearRotationJournal(s.m.dir, purge.ArchiveID); err != nil {
		return err
	}
	if err := purgeTaskArchiveOwnedRemnants(f, purge.ArchivePath, purge.ArchiveID); err != nil {
		return err
	}
	return s.m.pg.CompleteTaskArchivePurge(s.ctx, purge.ArchiveID)
}

func (s *Server) drainTaskArchivePurgesLocked() error {
	purges, err := s.m.pg.PendingTaskArchivePurges(s.ctx)
	if err != nil {
		return err
	}
	var errs []error
	for i := range purges {
		if err := s.confirmTaskArchivePurge(&purges[i]); err != nil {
			errs = append(errs, fmt.Errorf("archive %d pending purge: %w", purges[i].ArchiveID, err))
		}
	}
	return errors.Join(errs...)
}
