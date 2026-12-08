package state

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/gofrs/flock"
)

// ErrLocked indicates that the state directory lock is held by another process
// or another open lock handle.
var ErrLocked = errors.New("state directory is locked by another process")

// FileLock represents an exclusive non-blocking advisory lock on the state
// directory.
type FileLock struct {
	mu     sync.Mutex
	fl     *flock.Flock
	closed bool
}

// TryAcquireLock acquires an exclusive non-blocking flock on mf-pull.lock in
// dir, returning ErrLocked if the lock is already held.
func TryAcquireLock(dir string) (*FileLock, error) {
	if err := EnsureDir(dir); err != nil {
		return nil, err
	}

	lockPath := filepath.Join(dir, "mf-pull.lock")
	fl := flock.New(lockPath, flock.SetPermissions(FileMode))

	locked, err := fl.TryLock()
	if err != nil {
		return nil, fmt.Errorf("acquire lock %q: %w", lockPath, err)
	}
	if !locked {
		return nil, ErrLocked
	}

	info, err := os.Stat(lockPath)
	if err != nil {
		if unlockErr := fl.Unlock(); unlockErr != nil {
			return nil, fmt.Errorf("stat lock file %q: %w", lockPath, errors.Join(err, unlockErr))
		}
		return nil, fmt.Errorf("stat lock file %q: %w", lockPath, err)
	}
	if (info.Mode().Perm() & 0o077) != 0 {
		if chmodErr := os.Chmod(lockPath, FileMode); chmodErr != nil {
			if unlockErr := fl.Unlock(); unlockErr != nil {
				return nil, fmt.Errorf("chmod lock file %q: %w", lockPath, errors.Join(chmodErr, unlockErr))
			}
			return nil, fmt.Errorf("chmod lock file %q: %w", lockPath, chmodErr)
		}
	}

	return &FileLock{fl: fl}, nil
}

// Release unlocks and closes the lock file. Calling Release on a nil lock or
// calling it multiple times is safe.
func (l *FileLock) Release() error {
	if l == nil {
		return nil
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed || l.fl == nil {
		return nil
	}
	l.closed = true

	err := l.fl.Unlock()
	l.fl = nil
	if err != nil {
		return fmt.Errorf("release lock: %w", err)
	}
	return nil
}
