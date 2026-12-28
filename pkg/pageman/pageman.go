// Package pageman keeps values encrypted in memory while they are not in use.
package pageman

import (
	"errors"
	"sync"
	"time"
)

var (
	ErrAlreadyLocked   = errors.New("pageman: buffer already locked")
	ErrAlreadyUnlocked = errors.New("pageman: buffer already unlocked")
	ErrClosed          = errors.New("pageman: buffer closed")
)

// SecureBuffer keeps a value encrypted in memory except while it is in use. It
// defeats a search of a memory image, not a debugger on the running process.
type SecureBuffer struct {
	lastAccess time.Time
	seal       sealer
	data       []byte
	encrypted  []byte
	autoLock   time.Duration
	mu         sync.Mutex
	locked     bool
	closed     bool
}

func NewSecureBuffer(initialData []byte, autoLock time.Duration) *SecureBuffer {
	sb := &SecureBuffer{
		data:       make([]byte, len(initialData)),
		seal:       newSealer(),
		autoLock:   autoLock,
		lastAccess: time.Now(),
	}
	copy(sb.data, initialData)

	sb.encryptInPlace()
	sb.locked = true

	for i := range initialData {
		initialData[i] = 0
	}

	return sb
}

func (sb *SecureBuffer) Lock() error {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	if sb.closed {
		return ErrClosed
	}
	if sb.locked {
		return ErrAlreadyLocked
	}

	sb.encryptInPlace()
	sb.locked = true
	return nil
}

func (sb *SecureBuffer) Unlock() error {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	if sb.closed {
		return ErrClosed
	}
	if !sb.locked {
		return ErrAlreadyUnlocked
	}

	sb.decryptInPlace()
	sb.locked = false
	sb.lastAccess = time.Now()
	return nil
}

// Access runs fn on the plaintext and re-locks the buffer, also when fn panics.
// fn runs under the buffer lock: a call to a method of this buffer deadlocks.
func (sb *SecureBuffer) Access(fn func([]byte)) error {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	if sb.closed {
		return ErrClosed
	}

	if sb.locked {
		sb.decryptInPlace()
		sb.locked = false
		defer func() {
			sb.encryptInPlace()
			sb.locked = true
		}()
	}

	sb.lastAccess = time.Now()
	fn(sb.data)
	return nil
}

func (sb *SecureBuffer) Close() {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	if sb.closed {
		return
	}

	clear(sb.data)
	clear(sb.encrypted)
	sb.seal.wipe()
	sb.data = nil
	sb.encrypted = nil
	sb.locked = true
	sb.closed = true
}

func (sb *SecureBuffer) IsLocked() bool {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.locked
}

func (sb *SecureBuffer) IsClosed() bool {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.closed
}

func (sb *SecureBuffer) LastAccess() time.Time {
	sb.mu.Lock()
	defer sb.mu.Unlock()
	return sb.lastAccess
}

func (sb *SecureBuffer) AutoLockDuration() time.Duration {
	return sb.autoLock
}

func (sb *SecureBuffer) forceLock() {
	sb.mu.Lock()
	defer sb.mu.Unlock()

	if sb.closed || sb.locked {
		return
	}

	sb.encryptInPlace()
	sb.locked = true
}

// lockIfExpired skips a buffer that is in use, so that one long Access does not
// stall the Guard.
func (sb *SecureBuffer) lockIfExpired(now time.Time) {
	if !sb.mu.TryLock() {
		return
	}
	defer sb.mu.Unlock()

	if sb.closed || sb.locked || now.Sub(sb.lastAccess) <= sb.autoLock {
		return
	}

	sb.encryptInPlace()
	sb.locked = true
}

func (sb *SecureBuffer) encryptInPlace() {
	if len(sb.data) == 0 {
		return
	}

	sb.seal.rekey()
	sb.encrypted = make([]byte, len(sb.data))
	sb.seal.xor(sb.encrypted, sb.data)

	clear(sb.data)
	sb.data = nil
}

func (sb *SecureBuffer) decryptInPlace() {
	if len(sb.encrypted) == 0 {
		return
	}

	sb.data = make([]byte, len(sb.encrypted))
	sb.seal.xor(sb.data, sb.encrypted)

	sb.seal.wipe()
	clear(sb.encrypted)
	sb.encrypted = nil
}
