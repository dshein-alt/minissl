//go:build unix

package ca

import (
	"fmt"
	"os"
	"syscall"
	"time"
)

type flock struct {
	f *os.File
}

// acquireLock takes an exclusive flock(2) on the lock file, retrying until
// timeout. The kernel drops the lock if the process dies, so no stale-lock
// recovery is needed on unix.
func acquireLock(path string, timeout time.Duration) (lock, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	deadline := time.Now().Add(timeout)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			if _, err := f.Write([]byte("minissl\n")); err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("lock file: %w", err)
			}
			return &flock{f: f}, nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			_ = f.Close()
			return nil, fmt.Errorf("flock: %w", err)
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("state directory is busy (another minissl process holds %s)", path)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func (l *flock) Close() error {
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	return l.f.Close()
}
