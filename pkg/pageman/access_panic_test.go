package pageman

import (
	"testing"
	"time"
)

func panicInAccess(t *testing.T, sb *SecureBuffer) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("callback panic was swallowed")
		}
	}()
	_ = sb.Access(func([]byte) { panic("callback") })
}

func TestAccessRelocksAfterPanic(t *testing.T) {
	sb := NewSecureBuffer([]byte("DUMMY-SECRET"), time.Hour)
	panicInAccess(t, sb)

	if !sb.mu.TryLock() {
		t.Fatal("buffer mutex still held")
	}
	locked, plain := sb.locked, string(sb.data)
	sb.mu.Unlock()
	if !locked || plain != "" {
		t.Errorf("locked=%v data=%q, want locked and empty", locked, plain)
	}
	sb.Close()
}

func TestGuardSkipsBusyBuffer(t *testing.T) {
	busy := NewSecureBuffer([]byte("busy"), time.Nanosecond)
	idle := NewSecureBuffer([]byte("idle"), time.Nanosecond)
	if err := busy.Unlock(); err != nil {
		t.Fatal(err)
	}
	if err := idle.Unlock(); err != nil {
		t.Fatal(err)
	}
	g := NewGuard(time.Hour)
	g.Watch(busy)
	g.Watch(idle)

	entered, release := make(chan struct{}), make(chan struct{})
	go func() {
		_ = busy.Access(func([]byte) { close(entered); <-release })
	}()
	<-entered
	defer close(release)

	done := make(chan struct{})
	go func() { g.enforceAutoLock(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Guard stalled on a busy buffer")
	}
	if !idle.IsLocked() {
		t.Error("idle buffer was not re-locked")
	}
}
