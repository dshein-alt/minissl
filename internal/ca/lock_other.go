//go:build !unix

package ca

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type dirLock struct {
	dir  string
	file string
}

// acquireLock is the portable fallback for platforms without flock(2): an
// O_EXCL lock file, broken when it is older than lockStaleAfter (a process
// killed with the lock held would otherwise wedge the state directory).
func acquireLock(path string, timeout time.Duration) (lock, error) {
	dir := filepath.Dir(path)
	deadline := time.Now().Add(timeout)
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "minissl pid=%d\n", os.Getpid())
			return &dirLock{dir: dir, file: path}, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("lock file: %w", err)
		}
		if st, statErr := os.Stat(path); statErr == nil && time.Since(st.ModTime()) > lockStaleAfter {
			_ = os.Remove(path)
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("state directory is busy (stale lock file %s, delete it if no minissl is running)", path)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (l *dirLock) Close() error { return os.Remove(l.file) }
