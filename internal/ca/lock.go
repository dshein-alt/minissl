package ca

import (
	"io"
	"time"
)

// lockTimeout is how long a mutating operation waits for another process to
// release the state directory before giving up.
const lockTimeout = 10 * time.Second

// lockStaleAfter is used by the portable fallback lock only: a lock file left
// behind by a killed process is broken after this long.
const lockStaleAfter = 60 * time.Second

// lock is an exclusive lock over the whole state directory. openssl's
// index.txt is not concurrency-safe and neither is our db.json: every
// operation that reads the database, mutates it and writes it back runs under
// this lock, so two `minissl issue` invocations cannot lose a serial number.
type lock interface {
	io.Closer
}
