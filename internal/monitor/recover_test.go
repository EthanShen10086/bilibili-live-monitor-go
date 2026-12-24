package monitor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestGoRecoversBackgroundPanic(t *testing.T) {
	var recovered atomic.Value
	SetPanicHook(func(name string, rec any) {
		recovered.Store(fmt.Sprintf("%s:%v", name, rec))
	})
	defer SetPanicHook(nil)

	done := make(chan struct{})
	Go("unit-worker", func() {
		defer close(done)
		panic("background boom")
	})
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("panic recovery hung")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if v, _ := recovered.Load().(string); v == "unit-worker:background boom" {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("panic was not recovered", recovered.Load())
}

func TestRecoveredPanicRedactsSecrets(t *testing.T) {
	t.Setenv("FEISHU_WEBHOOK_SECRET", "panic-secret-value")
	RememberSecrets()
	reported := make(chan string, 1)
	SetPanicHook(func(name string, rec any) {
		reported <- name + ":" + Redact(fmt.Sprint(rec))
	})
	defer SetPanicHook(nil)
	Go("redact-worker", func() {
		panic("failed with panic-secret-value")
	})
	select {
	case got := <-reported:
		if strings.Contains(got, "panic-secret-value") || !strings.Contains(got, "redact-worker") || !strings.Contains(got, redacted) {
			t.Fatal(got)
		}
	case <-time.After(time.Second):
		t.Fatal("panic was not recovered")
	}
}

func TestNotifyShutdownSIGINTAndSIGTERM(t *testing.T) {
	if os.Getenv("MONITOR_SHUTDOWN_SIGNAL_TEST") == "1" {
		ctx, stop := NotifyShutdown()
		defer stop()
		fmt.Println("READY")
		<-ctx.Done()
		fmt.Println("STOPPED")
		os.Exit(0)
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestNotifyShutdownSIGINTAndSIGTERM$")
			cmd.Env = append(os.Environ(), "MONITOR_SHUTDOWN_SIGNAL_TEST=1")
			stdout, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			ready := make(chan struct{})
			go func() {
				buf := make([]byte, 64)
				for {
					n, err := stdout.Read(buf)
					if n > 0 && strings.Contains(string(buf[:n]), "READY") {
						close(ready)
						return
					}
					if err != nil {
						return
					}
				}
			}()
			select {
			case <-ready:
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatal("child did not become ready")
			}
			if e = cmd.Process.Signal(sig); e != nil {
				t.Fatal(e)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case e = <-done:
				if e != nil {
					t.Fatal(e)
				}
			case <-time.After(5 * time.Second):
				_ = cmd.Process.Kill()
				t.Fatal("signal shutdown timed out")
			}
		})
	}
}

func TestRunGracefulShutdownWritesStoppedStatus(t *testing.T) {
	c := testConfig(t)
	c.Schedule.Weekdays = []int{}
	t.Setenv(c.Notification.Group.Webhook, "https://open.feishu.cn/open-apis/bot/v2/hook/test")
	t.Setenv(c.Notification.Group.Secret, "unit-secret")
	root := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, root, c, NewHTTP()) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s, _ := ReadStatus(root)
		if s.Running && s.State == "outside_window" {
			cancel()
			select {
			case e := <-done:
				if e != nil {
					t.Fatal(e)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("graceful shutdown blocked")
			}
			stopped, e := ReadStatus(root)
			if e != nil || stopped.Running || stopped.State != "stopped" {
				t.Fatal(stopped, e)
			}
			if _, e = os.Stat(filepath.Join(root, "var/instance.guard.lock")); !os.IsNotExist(e) {
				t.Fatal("instance lock remained after shutdown")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	t.Fatal("worker did not start")
}
