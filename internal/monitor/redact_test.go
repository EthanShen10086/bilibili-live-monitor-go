package monitor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRedactSecretsTokensWebhooksAndCookies(t *testing.T) {
	t.Setenv("FEISHU_WEBHOOK", "https://open.feishu.cn/open-apis/bot/v2/hook/live-secret-hook")
	t.Setenv("FEISHU_WEBHOOK_SECRET", "webhook-secret-value")
	t.Setenv("FEISHU_APP_SECRET", "app-secret-value")
	t.Setenv("BILI_ACCESS_KEY_SECRET", "bili-access-secret")
	RememberSecrets()

	input := strings.Join([]string{
		"webhook=https://open.feishu.cn/open-apis/bot/v2/hook/live-secret-hook",
		"sign secret webhook-secret-value",
		"Authorization: Bearer tenant-token-xyz",
		"Cookie: session=abc123; theme=dark",
		`{"tenant_access_token":"t-abc","app_secret":"app-secret-value"}`,
		"access_key_secret=bili-access-secret",
	}, "\n")
	got := Redact(input)
	for _, leak := range []string{
		"live-secret-hook",
		"webhook-secret-value",
		"tenant-token-xyz",
		"session=abc123",
		"t-abc",
		"app-secret-value",
		"bili-access-secret",
	} {
		if strings.Contains(got, leak) {
			t.Fatalf("secret leaked %q in %q", leak, got)
		}
	}
	if !strings.Contains(got, redacted) {
		t.Fatal(got)
	}
	if RedactError(errors.New("failed calling https://open.feishu.cn/open-apis/bot/v2/hook/live-secret-hook")) == "" {
		t.Fatal("empty redacted error")
	}
	if strings.Contains(RedactError(errors.New("cookie: sid=private-cookie")), "private-cookie") {
		t.Fatal("cookie leaked from error")
	}
}

func TestRedactAppliedToEventsStatusAndLogs(t *testing.T) {
	t.Setenv("FEISHU_WEBHOOK_SECRET", "event-secret-value")
	RememberSecrets()
	root := t.TempDir()
	Event(root, "notification_error", "sign failed event-secret-value")
	body, e := os.ReadFile(filepath.Join(root, "var/events.log"))
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(body), "event-secret-value") {
		t.Fatal(string(body))
	}

	writer := StatusWriter{File: filepath.Join(root, "var/status.json")}
	status := Status{Running: true, LastError: "Authorization: Bearer status-token-value"}
	if e = writer.Report(&status, time.Now(), false); e != nil {
		t.Fatal(e)
	}
	saved, e := ReadStatus(root)
	if e != nil || strings.Contains(saved.LastError, "status-token-value") {
		t.Fatal(saved, e)
	}

	logFile := filepath.Join(root, "var/service.log")
	w := &logWriter{file: logFile}
	if _, e = w.Write([]byte("Cookie: sid=log-cookie-value\n")); e != nil {
		t.Fatal(e)
	}
	if e = w.Flush(); e != nil {
		t.Fatal(e)
	}
	logged, e := os.ReadFile(logFile)
	if e != nil || strings.Contains(string(logged), "log-cookie-value") {
		t.Fatal(string(logged), e)
	}
}
