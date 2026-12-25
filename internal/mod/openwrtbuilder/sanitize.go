package openwrtbuilder

import (
	"regexp"
	"strings"
)

var (
	rePrivateKeyBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reAuthHeader      = regexp.MustCompile(`(?i)(Authorization\s*:\s*(?:Bearer|Basic)\s+)[^\s"'\r\n]+`)
	reBearerInline    = regexp.MustCompile(`(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{6,}`)
	reJSONSecret      = regexp.MustCompile(`(?i)("(?:password|passwd|pwd|token|auth_token|access_token|secret|api_key|apikey|private_key|initial_root_password)"\s*:\s*")[^"]*(")`)
	reKVSecret        = regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|auth_token|access_token|secret|api_key|apikey|private_key|initial_root_password)(\s*[:=]\s*)([^\s"',;\r\n]+)`)
	rePasswdRootLine  = regexp.MustCompile(`(?im)^.*passwd\s+root.*$`)
)

// ZeroBytes 在内存中显式覆写清零敏感字节切片（用于 SSH secret、初始 root 密码等）。
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// SanitizeText 对日志、错误信息与核查报告执行强脱敏，清除密码、Token、API Key、私钥块与 passwd root 命令行。
func SanitizeText(input string) string {
	out := rePrivateKeyBlock.ReplaceAllString(input, "[REDACTED_PRIVATE_KEY]")
	out = rePasswdRootLine.ReplaceAllString(out, "[REDACTED_PASSWORD_COMMAND]")
	out = reAuthHeader.ReplaceAllString(out, "${1}[REDACTED]")
	out = reBearerInline.ReplaceAllString(out, "${1}[REDACTED]")
	out = reJSONSecret.ReplaceAllString(out, "${1}[REDACTED]${2}")
	out = reKVSecret.ReplaceAllString(out, "${1}${2}[REDACTED]")
	return out
}

func toLF(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}
