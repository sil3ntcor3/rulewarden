package auth

import (
	"context"
	"fmt"
)

// Limiter is a counting semaphore that bounds how many Argon2id computations run at once.
// With m=64 MiB, two concurrent hashes cap hashing memory at about 128 MiB no matter how
// many login requests arrive (threat model D2).
type Limiter struct {
	slots chan struct{}
}

// NewLimiter returns a Limiter allowing n concurrent holders (n < 1 is treated as 1).
func NewLimiter(n int) *Limiter {
	if n < 1 {
		n = 1
	}
	return &Limiter{slots: make(chan struct{}, n)}
}

// Acquire waits for a free slot or for ctx to end. On success the returned function must
// be called exactly once to release the slot.
func (l *Limiter) Acquire(ctx context.Context) (release func(), err error) {
	if err := ctx.Err(); err != nil { // an ended request never takes a free slot
		return nil, fmt.Errorf("%w: %v", ErrBusy, err)
	}
	select {
	case l.slots <- struct{}{}:
		return func() { <-l.slots }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %v", ErrBusy, ctx.Err())
	}
}

// Capacity returns the maximum number of concurrent holders.
func (l *Limiter) Capacity() int { return cap(l.slots) }

// InUse returns the number of slots currently held.
func (l *Limiter) InUse() int { return len(l.slots) }
