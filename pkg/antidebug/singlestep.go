package antidebug

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

var (
	ssMu      sync.Mutex
	ssCount   int
	ssStop    chan struct{}
	ssChannel chan os.Signal
)

func InstallSingleStepDetector() error {
	ssMu.Lock()
	defer ssMu.Unlock()
	if ssStop != nil {
		return nil
	}
	// The goroutine reads its own copies of the channels: Uninstall sets the
	// package variables to nil under ssMu, which would race with a goroutine
	// selecting on them directly.
	stop := make(chan struct{})
	channel := make(chan os.Signal, 16)
	ssStop = stop
	ssChannel = channel
	signal.Notify(channel, syscall.SIGTRAP)
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				ssMu.Lock()
				ssCount = 0
				ssMu.Unlock()
			case <-channel:
				ssMu.Lock()
				ssCount++
				ssMu.Unlock()
			}
		}
	}()
	return nil
}

func WasSingleStepped() bool {
	ssMu.Lock()
	defer ssMu.Unlock()
	return ssCount > 10
}

func UninstallSingleStepDetector() {
	ssMu.Lock()
	defer ssMu.Unlock()
	if ssStop == nil {
		return
	}
	close(ssStop)
	ssStop = nil
	if ssChannel != nil {
		signal.Stop(ssChannel)
		ssChannel = nil
	}
}
