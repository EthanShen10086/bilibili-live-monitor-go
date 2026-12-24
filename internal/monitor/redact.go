package monitor

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const redacted = "[REDACTED]"

var (
	secretMu     sync.RWMutex
	secretValues []string
	secretSeen   = map[string]struct{}{}
)

var secretName = regexp.MustCompile(`(?i)(secret|token|webhook|cookie|password|passwd|authorization|access[_-]?key|api[_-]?key|app[_-]?secret|anchor)`)

var redactPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`https://open\.feishu\.cn/open-apis/bot/v2/hook/[A-Za-z0-9._~-]+`), "https://open.feishu.cn/open-apis/bot/v2/hook/" + redacted},
	{regexp.MustCompile(`(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]+`), "${1}" + redacted},
	{regexp.MustCompile(`(?i)(authorization\s*[:=]\s*(?:bearer\s+)?)[^\s]+`), "${1}" + redacted},
	{regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._\-+/=]+`), "${1}" + redacted},
	{regexp.MustCompile(`(?i)((?:tenant_access_token|access_token|app_secret|webhook_secret|refresh_token|id_token|secret|token|cookie|password)["']?\s*[:=]\s*["']?)[^"'&\s,}]+`), "${1}" + redacted},
}

func init() {
	RememberSecrets()
}

// RememberSecrets snapshots credential-like environment values so later logs can redact them.
func RememberSecrets(extraNames ...string) {
	secretMu.Lock()
	defer secretMu.Unlock()
	add := func(v string) {
		v = strings.TrimSpace(v)
		if len(v) < 6 {
			return
		}
		if _, ok := secretSeen[v]; ok {
			return
		}
		secretSeen[v] = struct{}{}
		secretValues = append(secretValues, v)
	}
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if secretName.MatchString(k) {
			add(v)
		}
	}
	for _, name := range extraNames {
		if name == "" {
			continue
		}
		add(os.Getenv(name))
	}
	sort.Slice(secretValues, func(i, j int) bool { return len(secretValues[i]) > len(secretValues[j]) })
}

func (c Config) rememberSecrets() {
	RememberSecrets(
		c.Notification.Group.Webhook,
		c.Notification.Group.Secret,
		c.Notification.Private.AppID,
		c.Notification.Private.Secret,
		c.Notification.Private.ID,
		c.Detector.Official.AppID,
		c.Detector.Official.KeyID,
		c.Detector.Official.KeySecret,
		c.Detector.Official.Anchor,
	)
}

// Redact removes secrets, tokens, webhook URLs and cookies from log and error text.
func Redact(s string) string {
	if s == "" {
		return s
	}
	secretMu.RLock()
	values := append([]string(nil), secretValues...)
	secretMu.RUnlock()
	for _, v := range values {
		if v != "" && strings.Contains(s, v) {
			s = strings.ReplaceAll(s, v, redacted)
		}
	}
	for _, p := range redactPatterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

func RedactBytes(p []byte) []byte {
	if len(p) == 0 {
		return p
	}
	return []byte(Redact(string(p)))
}

func RedactError(err error) string {
	if err == nil {
		return ""
	}
	return Redact(err.Error())
}
