// Package state provides atomic persistence, advisory file locking,
// and state storage for mf-pull.
package state

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/google/renameio/v2"
)

const (
	// DirMode is the owner-only permission mode used for the state directory.
	DirMode = os.FileMode(0o700)
	// FileMode is the owner-only permission mode used for state files.
	FileMode = os.FileMode(0o600)
)

// WriteHooks provides optional callbacks to observe or inject failures
// during AtomicWriteFile.
type WriteHooks struct {
	BeforeRename func(tmpPath, targetPath string) error
	SyncDir      func(dir string) error
}

// EnsureDir creates dir with DirMode if needed and ensures it is a directory
// with owner-only permissions.
func EnsureDir(dir string) error {
	if err := os.MkdirAll(dir, DirMode); err != nil {
		return fmt.Errorf("create state directory %q: %w", dir, err)
	}

	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat state directory %q: %w", dir, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("state path %q is not a directory", dir)
	}

	if (info.Mode().Perm() & 0o077) != 0 {
		if chmodErr := os.Chmod(dir, DirMode); chmodErr != nil {
			return fmt.Errorf("chmod state directory %q: %w", dir, chmodErr)
		}
	}

	return nil
}

// AtomicWriteFile writes data to path atomically via a temporary file in the
// same directory, syncing both the temporary file and the parent directory.
func AtomicWriteFile(path string, data []byte, mode os.FileMode, hooks *WriteHooks) error {
	dir := filepath.Dir(path)
	if err := EnsureDir(dir); err != nil {
		return err
	}

	pf, err := renameio.NewPendingFile(
		path,
		renameio.WithTempDir(dir),
		renameio.WithStaticPermissions(mode),
	)
	if err != nil {
		return fmt.Errorf("create pending file for %q: %w", path, err)
	}
	defer func() { _ = pf.Cleanup() }()

	n, writeErr := pf.Write(data)
	if writeErr != nil {
		return fmt.Errorf("write temp file %q: %w", pf.Name(), writeErr)
	}
	if n != len(data) {
		return fmt.Errorf("write temp file %q: %w", pf.Name(), io.ErrShortWrite)
	}

	if hooks != nil && hooks.BeforeRename != nil {
		if err = hooks.BeforeRename(pf.Name(), path); err != nil {
			return fmt.Errorf("before rename hook: %w", err)
		}
	}

	if err = pf.CloseAtomicallyReplace(); err != nil {
		return fmt.Errorf("atomically replace %q: %w", path, err)
	}

	return syncDir(dir, hooks)
}

type dirSyncer interface {
	Sync() error
	Close() error
}

func syncDir(dir string, hooks *WriteHooks) error {
	if hooks != nil && hooks.SyncDir != nil {
		if err := hooks.SyncDir(dir); err != nil {
			return fmt.Errorf("sync parent directory %q: %w", dir, err)
		}
	}
	return syncDirWithOpener(dir, func(p string) (dirSyncer, error) {
		return os.Open(p)
	})
}

func syncDirWithOpener(dir string, openDir func(string) (dirSyncer, error)) error {
	d, err := openDir(dir)
	if err != nil {
		return fmt.Errorf("open parent directory %q for sync: %w", dir, err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if joinErr := errors.Join(syncErr, closeErr); joinErr != nil {
		return fmt.Errorf("sync parent directory %q: %w", dir, joinErr)
	}
	return nil
}
