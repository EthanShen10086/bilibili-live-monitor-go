package monitor

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// NotifyShutdown cancels the returned context on SIGINT or SIGTERM.
func NotifyShutdown() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGINT, syscall.SIGTERM)
}
