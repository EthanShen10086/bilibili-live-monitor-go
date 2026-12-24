package main

import (
	"fmt"
	"os"

	"github.com/EthanShen10086/bilibili-live-monitor-go/internal/monitor"
)

func main() {
	defer func() {
		if recovered := recover(); recovered != nil {
			fmt.Fprintln(os.Stderr, monitor.Redact(fmt.Sprint(recovered)))
			os.Exit(1)
		}
	}()
	ctx, cancel := monitor.NotifyShutdown()
	defer cancel()
	o, e := monitor.ParseOptions(os.Args[1:])
	var closeLogs func()
	if e == nil && o.Managed != "" {
		closeLogs, e = monitor.CaptureManagedLogs(o.Root)
	}
	if e == nil {
		e = monitor.CLI(ctx, o)
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, monitor.RedactError(e))
		if closeLogs != nil {
			closeLogs()
		}
		os.Exit(1)
	}
	if closeLogs != nil {
		closeLogs()
	}
}
