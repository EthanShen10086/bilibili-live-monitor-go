package monitor

import (
	"fmt"
	"os"
	"runtime/debug"
	"sync"
)

var (
	panicMu   sync.Mutex
	panicHook func(name string, recovered any)
)

// SetPanicHook overrides panic reporting. Tests use it to observe recovery.
func SetPanicHook(hook func(name string, recovered any)) {
	panicMu.Lock()
	panicHook = hook
	panicMu.Unlock()
}

func reportPanic(name string, recovered any) {
	panicMu.Lock()
	hook := panicHook
	panicMu.Unlock()
	if hook != nil {
		hook(name, recovered)
		return
	}
	fmt.Fprintf(os.Stderr, "panic in %s: %s\n%s", name, Redact(fmt.Sprint(recovered)), Redact(string(debug.Stack())))
}

// Recover logs a panic from the current goroutine without crashing the process.
func Recover(name string) {
	if recovered := recover(); recovered != nil {
		reportPanic(name, recovered)
	}
}

// Go starts a background goroutine that recovers panics instead of aborting the process.
func Go(name string, fn func()) {
	go func() {
		defer Recover(name)
		fn()
	}()
}
