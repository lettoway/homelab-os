package openwrtbuilder

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

const (
	DefaultSSHDialTimeout    = 15 * time.Second
	DefaultSSHProbeTimeout   = 30 * time.Second
	DefaultSSHBackupTimeout  = 60 * time.Second
	MaxBackupDownloadBytes   = 256 * 1024 * 1024 // 256 MiB
)

var (
	// ErrHostKeyMismatch 表示 SSH 握手时主机指纹与 expected_host_key_fp 不一致（HTTP 403，绝不发送凭据）。
	ErrHostKeyMismatch = errors.New("安全红线拦截: 远端 SSH 主机指纹与 expected_host_key_fp 不匹配，已中止握手（未发送凭据）")

	// CriticalSysupgradePaths 备份前必须核验的持久化路径（含 /etc/config/frpc 与 /etc/config/frps）。
	CriticalSysupgradePaths = []string{
		"/etc/openclash/",
		"/etc/tailscale/",
		"/etc/frp/",
		"/etc/config/frpc",
		"/etc/config/frps",
	}
)

// HostKeyMismatchError 携带实际探测到的主机指纹，便于前端展示与二次确认。
type HostKeyMismatchError struct {
	Expected string
	Actual   string
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("%s（期望=%s，实际=%s）", ErrHostKeyMismatch.Error(), e.Expected, e.Actual)
}

func (e *HostKeyMismatchError) Unwrap() error {
	return ErrHostKeyMismatch
}

// LiveSSHRequest 是 POST /live/probe 与 POST /live/backup 的一次性内存态连接参数。
type LiveSSHRequest struct {
	Host              string `json:"host"`
	Port              int    `json:"port"`
	Username          string `json:"username"`
	AuthMode          string `json:"auth_mode"` // "password" | "key"
	Secret            string `json:"secret"`
	ExpectedHostKeyFP string `json:"expected_host_key_fp,omitempty"`
}

// LiveProbeResult 是现网种子提取结果（绝不回显 secret）。
type LiveProbeResult struct {
	DryRun             bool               `json:"dry_run"`
	HostKeyFingerprint string             `json:"host_key_fingerprint,omitempty"`
	Baseline           *LiveRouterBaseline `json:"baseline,omitempty"`
	PlannedCommands    []string           `json:"planned_commands,omitempty"`
	Summary            string             `json:"summary"`
}

// LiveBackupResult 是现网 OpenWrt 配置备份结果。
type LiveBackupResult struct {
	DryRun             bool     `json:"dry_run"`
	HostKeyFingerprint string   `json:"host_key_fingerprint,omitempty"`
	BackupFilePath     string   `json:"backup_file_path,omitempty"`
	SizeBytes          int64    `json:"size_bytes,omitempty"`
	SHA256             string   `json:"sha256,omitempty"`
	PresentPaths       []string `json:"present_paths,omitempty"`
	Warnings           []string `json:"warnings,omitempty"`
	PlannedCommands    []string `json:"planned_commands,omitempty"`
	Summary            string   `json:"summary"`
}

// ValidateAndNormalizeLiveSSHRequest 校验并补齐默认值（port 默认 22、范围 1..65535；username 默认 root）。
func ValidateAndNormalizeLiveSSHRequest(req LiveSSHRequest) (LiveSSHRequest, error) {
	out := req
	out.Host = strings.TrimSpace(out.Host)
	if out.Host == "" || strings.ContainsAny(out.Host, " \t\r\n/\\;") || strings.HasPrefix(out.Host, "-") {
		return out, fmt.Errorf("非法的 host 参数 %q", req.Host)
	}
	if out.Port == 0 {
		out.Port = 22
	}
	if out.Port < 1 || out.Port > 65535 {
		return out, fmt.Errorf("非法的 port 参数 %d（范围 1..65535）", out.Port)
	}
	out.Username = strings.TrimSpace(out.Username)
	if out.Username == "" {
		out.Username = "root"
	}
	if strings.ContainsAny(out.Username, " \t\r\n;") || strings.HasPrefix(out.Username, "-") {
		return out, fmt.Errorf("非法的 username 参数 %q", req.Username)
	}
	out.AuthMode = strings.ToLower(strings.TrimSpace(out.AuthMode))
	if out.AuthMode == "" {
		out.AuthMode = "password"
	}
	if out.AuthMode != "password" && out.AuthMode != "key" {
		return out, fmt.Errorf("非法的 auth_mode %q（仅允许 password 或 key）", req.AuthMode)
	}
	return out, nil
}

// SSHSession 抽象一次性 SSH 会话（生产使用 golang.org/x/crypto/ssh，测试可注入 mock）。
type SSHSession interface {
	HostKeyFingerprint() string
	RunCommand(ctx context.Context, cmd string) (stdout string, stderr string, err error)
	ReadRemoteFile(ctx context.Context, remotePath string, limitBytes int64) ([]byte, error)
	Close() error
}

// SSHDialer 抽象 SSH 连接工厂（测试可注入 mock，严禁在单测连接真实路由器）。
type SSHDialer func(ctx context.Context, req LiveSSHRequest, secretBytes []byte) (SSHSession, error)

// realSSHSession 实现基于 golang.org/x/crypto/ssh 的纯 Go 内存态会话。
type realSSHSession struct {
	client *ssh.Client
	hostFP string
}

func (s *realSSHSession) HostKeyFingerprint() string { return s.hostFP }

func (s *realSSHSession) Close() error {
	if s.client != nil {
		return s.client.Close()
	}
	return nil
}

func (s *realSSHSession) RunCommand(ctx context.Context, cmd string) (string, string, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return "", "", err
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmd)
	}()

	select {
	case <-ctx.Done():
		_ = sess.Close()
		return stdout.String(), stderr.String(), ctx.Err()
	case runErr := <-done:
		return stdout.String(), stderr.String(), runErr
	}
}

func (s *realSSHSession) ReadRemoteFile(ctx context.Context, remotePath string, limitBytes int64) ([]byte, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	stdoutPipe, err := sess.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd := fmt.Sprintf("cat '%s'", escapeSingleQuoted(remotePath))
	if err := sess.Start(cmd); err != nil {
		return nil, err
	}

	limited := io.LimitReader(stdoutPipe, limitBytes+1)
	data, readErr := io.ReadAll(limited)
	waitErr := sess.Wait()
	if readErr != nil {
		return nil, readErr
	}
	if int64(len(data)) > limitBytes {
		return nil, fmt.Errorf("远端备份包体积超过 %d 字节上限", limitBytes)
	}
	if waitErr != nil {
		return nil, waitErr
	}
	return data, nil
}

// DefaultSSHDial 使用纯 Go golang.org/x/crypto/ssh 建立一次性会话；
// 若传入 expected_host_key_fp 且不匹配，在 HostKeyCallback 阶段即中止握手，绝不发送凭据。
func DefaultSSHDial(ctx context.Context, req LiveSSHRequest, secretBytes []byte) (SSHSession, error) {
	var authMethods []ssh.AuthMethod
	switch req.AuthMode {
	case "key":
		signer, err := ssh.ParsePrivateKey(secretBytes)
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 私钥失败: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	default:
		pwd := string(secretBytes)
		authMethods = append(authMethods, ssh.Password(pwd))
	}

	var observedFP string
	expectedFP := strings.TrimSpace(req.ExpectedHostKeyFP)

	cfg := &ssh.ClientConfig{
		User: req.Username,
		Auth: authMethods,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			observedFP = ssh.FingerprintSHA256(key)
			if expectedFP != "" && !strings.EqualFold(observedFP, expectedFP) {
				return &HostKeyMismatchError{Expected: expectedFP, Actual: observedFP}
			}
			return nil
		},
		Timeout: DefaultSSHDialTimeout,
	}

	addr := net.JoinHostPort(req.Host, strconv.Itoa(req.Port))
	dialer := &net.Dialer{Timeout: DefaultSSHDialTimeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("SSH 拨号 %s 失败: %w", addr, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return &realSSHSession{
		client: ssh.NewClient(c, chans, reqs),
		hostFP: observedFP,
	}, nil
}

const liveProbeShellCommand = `if command -v apk >/dev/null 2>&1; then
  PM="apk"
  PKGS="$(apk list -I 2>/dev/null | awk '{print $1}' | sort -u)"
  if [ -z "$PKGS" ]; then PKGS="$(apk info | sort -u)"; fi
else
  PM="opkg"
  PKGS="$(opkg list-installed | sort -u)"
fi
MEDIA="$(uci -q get luci.main.mediaurlbase || echo '/luci-static/material3')"
THEME="${MEDIA##*/}"
KERNEL_VER="$(uname -r 2>/dev/null || true)"
if command -v fw4 >/dev/null 2>&1 || [ -x /sbin/fw4 ]; then
  FW_ARCH="fw4/nftables"
elif command -v fw3 >/dev/null 2>&1 || [ -x /sbin/fw3 ] || command -v iptables >/dev/null 2>&1; then
  FW_ARCH="fw3/iptables"
else
  FW_ARCH="unknown"
fi
NET_IP="$(uci -q get network.lan.ipaddr || true)"
NET_MASK="$(uci -q get network.lan.netmask || true)"
NET_GW="$(uci -q get network.lan.gateway || true)"
NET_DNS="$(uci -q get network.lan.dns || true)"
DHCP_IGNORE="$(uci -q get dhcp.lan.ignore || true)"
printf 'PM=%s\nTHEME=%s\nKERNEL_VER=%s\nFW_ARCH=%s\nNET_IP=%s\nNET_MASK=%s\nNET_GW=%s\nNET_DNS=%s\nDHCP_IGNORE=%s\n---PKGS---\n%s\n' "$PM" "$THEME" "$KERNEL_VER" "$FW_ARCH" "$NET_IP" "$NET_MASK" "$NET_GW" "$NET_DNS" "$DHCP_IGNORE" "$PKGS"`

// ProbeLiveRouter 执行现网只读探测（dry-run 下零外连仅返回预演计划；real 下通过内存态 SSH 提取并立即清零 secret）。
func ProbeLiveRouter(ctx context.Context, req LiveSSHRequest, dryRun bool, dialer SSHDialer) (*LiveProbeResult, error) {
	secretBytes := []byte(req.Secret)
	defer ZeroBytes(secretBytes)
	req.Secret = ""

	norm, err := ValidateAndNormalizeLiveSSHRequest(req)
	if err != nil {
		return nil, err
	}
	if dryRun {
		return &LiveProbeResult{
			DryRun: true,
			PlannedCommands: []string{
				fmt.Sprintf("ssh %s@%s:%d (auth=%s, readonly probe opkg/apk + uci)", norm.Username, norm.Host, norm.Port, norm.AuthMode),
			},
			Summary: fmt.Sprintf("[DRY-RUN] 已通过参数校验，未向 %s:%d 发起外部 SSH 连接", norm.Host, norm.Port),
		}, nil
	}
	if len(secretBytes) == 0 {
		return nil, errors.New("real 模式下 secret 不能为空")
	}
	if dialer == nil {
		dialer = DefaultSSHDial
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, DefaultSSHDialTimeout)
	sess, err := dialer(dialCtx, norm, secretBytes)
	dialCancel()
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	cmdCtx, cmdCancel := context.WithTimeout(ctx, DefaultSSHProbeTimeout)
	stdout, stderr, err := sess.RunCommand(cmdCtx, liveProbeShellCommand)
	cmdCancel()
	if err != nil {
		return nil, fmt.Errorf("探测现网 OpenWrt 失败: %w (%s)", err, SanitizeText(strings.TrimSpace(stderr)))
	}

	baseline := ParseLiveProbeOutput(stdout)
	return &LiveProbeResult{
		DryRun:             false,
		HostKeyFingerprint: sess.HostKeyFingerprint(),
		Baseline:           baseline,
		Summary:            fmt.Sprintf("已从 %s 提取 %d 个包（%s），主题=%s，内核=%s", norm.Host, len(baseline.InstalledPackages), baseline.PackageManager, baseline.ActiveTheme, baseline.KernelVersion),
	}, nil
}

// ParseLiveProbeOutput 解析现网只读探测输出（兼容 opkg 与 apk）。
func ParseLiveProbeOutput(raw string) *LiveRouterBaseline {
	lines := strings.Split(toLF(raw), "\n")
	pm := "opkg"
	theme := "material3"
	var kernelVer, fwArch, netIP, netMask, netGW, netDNS, dhcpIgnore string
	var pkgs []string
	vers := make(map[string]string)
	inPkgs := false

	for _, line := range lines {
		if line == "---PKGS---" {
			inPkgs = true
			continue
		}
		if !inPkgs {
			switch {
			case strings.HasPrefix(line, "PM="):
				pm = strings.TrimSpace(line[3:])
			case strings.HasPrefix(line, "THEME="):
				theme = strings.TrimSpace(line[6:])
			case strings.HasPrefix(line, "KERNEL_VER="):
				kernelVer = strings.TrimSpace(line[11:])
			case strings.HasPrefix(line, "FW_ARCH="):
				fwArch = strings.TrimSpace(line[8:])
			case strings.HasPrefix(line, "NET_IP="):
				netIP = strings.TrimSpace(line[7:])
			case strings.HasPrefix(line, "NET_MASK="):
				netMask = strings.TrimSpace(line[9:])
			case strings.HasPrefix(line, "NET_GW="):
				netGW = strings.TrimSpace(line[7:])
			case strings.HasPrefix(line, "NET_DNS="):
				netDNS = strings.TrimSpace(line[8:])
			case strings.HasPrefix(line, "DHCP_IGNORE="):
				dhcpIgnore = strings.TrimSpace(line[12:])
			}
		} else if t := strings.TrimSpace(line); t != "" {
			if idx := strings.Index(t, " - "); idx > 0 {
				name := strings.TrimSpace(t[:idx])
				ver := strings.TrimSpace(t[idx+3:])
				if name != "" {
					pkgs = append(pkgs, name)
					vers[strings.ToLower(name)] = ver
				}
			} else {
				fields := strings.Fields(t)
				if len(fields) > 0 {
					pkgs = append(pkgs, fields[0])
				}
			}
		}
	}

	themePkg := theme
	if themePkg != "" && !strings.HasPrefix(strings.ToLower(themePkg), "luci-theme-") {
		themePkg = "luci-theme-" + themePkg
	}
	if fwArch == "unknown" {
		fwArch = ""
	}
	dhcpBool := dhcpIgnore == "1" || strings.EqualFold(dhcpIgnore, "true")

	return &LiveRouterBaseline{
		PackageManager:    pm,
		InstalledPackages: sortUniqueStrings(pkgs),
		PackageVersions:   vers,
		FirewallFramework: fwArch,
		KernelVersion:     kernelVer,
		ActiveTheme:       themePkg,
		Network: &FirstBootInitConfig{
			LanIP:          netIP,
			Netmask:        netMask,
			Gateway:        netGW,
			DNS:            netDNS,
			DisableLanDHCP: dhcpBool,
		},
	}
}

// ParseBaselineText 解析离线粘贴的 .manifest / opkg list-installed / apk info 文本。
func ParseBaselineText(format, content string) (*LiveRouterBaseline, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	if f != "manifest" && f != "opkg" && f != "apk" {
		return nil, fmt.Errorf("不支持的基线格式 %q（仅允许 manifest | opkg | apk）", format)
	}
	if strings.TrimSpace(content) == "" {
		return nil, errors.New("基线内容不能为空")
	}
	vers := ParseManifestPackages(content)
	pkgs := make([]string, 0, len(vers))
	for k := range vers {
		pkgs = append(pkgs, k)
	}
	pm := f
	if pm == "manifest" {
		pm = "opkg"
		if _, ok := vers["apk"]; ok {
			pm = "apk"
		}
	}
	return &LiveRouterBaseline{
		PackageManager:    pm,
		InstalledPackages: sortUniqueStrings(pkgs),
		PackageVersions:   vers,
	}, nil
}

// InspectSysupgradeConf 检查 /etc/sysupgrade.conf 是否覆盖全部关键持久化路径（含 /etc/config/frpc 与 /etc/config/frps）。
func InspectSysupgradeConf(content string) (present, missing []string) {
	active := make(map[string]struct{})
	for _, raw := range strings.Split(toLF(content), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		active[strings.TrimRight(line, "/")] = struct{}{}
	}
	for _, target := range CriticalSysupgradePaths {
		norm := strings.TrimRight(target, "/")
		found := false
		if _, ok := active[norm]; ok {
			found = true
		} else {
			for a := range active {
				if strings.HasPrefix(a, norm+"/") || strings.HasPrefix(norm, a+"/") {
					found = true
					break
				}
			}
		}
		if found {
			present = append(present, target)
		} else {
			missing = append(missing, target)
		}
	}
	return present, missing
}

// BackupLiveRouter 执行现网配置备份（sysupgrade -b -> 256MiB 限流拉取 -> .part -> SHA-256 -> atomic rename 0600 -> 成败均清理远端临时包）。
func BackupLiveRouter(ctx context.Context, req LiveSSHRequest, backupsDir string, dryRun bool, dialer SSHDialer) (*LiveBackupResult, error) {
	secretBytes := []byte(req.Secret)
	defer ZeroBytes(secretBytes)
	req.Secret = ""

	norm, err := ValidateAndNormalizeLiveSSHRequest(req)
	if err != nil {
		return nil, err
	}
	if dryRun {
		return &LiveBackupResult{
			DryRun: true,
			PlannedCommands: []string{
				fmt.Sprintf("ssh %s@%s:%d cat /etc/sysupgrade.conf", norm.Username, norm.Host, norm.Port),
				fmt.Sprintf("ssh %s@%s:%d sysupgrade -b /tmp/homelab-ow-backup-<ts>.tar.gz && download (limit 256MiB) && rm -f", norm.Username, norm.Host, norm.Port),
			},
			Summary: fmt.Sprintf("[DRY-RUN] 已通过参数校验，未向 %s:%d 发起备份连接", norm.Host, norm.Port),
		}, nil
	}
	if len(secretBytes) == 0 {
		return nil, errors.New("real 模式下 secret 不能为空")
	}
	if dialer == nil {
		dialer = DefaultSSHDial
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, DefaultSSHDialTimeout)
	sess, err := dialer(dialCtx, norm, secretBytes)
	dialCancel()
	if err != nil {
		return nil, err
	}
	defer sess.Close()

	// 1. 核验 /etc/sysupgrade.conf
	confCtx, confCancel := context.WithTimeout(ctx, 15*time.Second)
	confOut, _, _ := sess.RunCommand(confCtx, "cat /etc/sysupgrade.conf 2>/dev/null || true")
	confCancel()
	present, missing := InspectSysupgradeConf(confOut)
	var warnings []string
	if len(missing) > 0 {
		warnings = append(warnings, fmt.Sprintf("/etc/sysupgrade.conf 缺少关键路径：%s", strings.Join(missing, ", ")))
	}

	stamp := time.Now().UTC().Format("20060102-150405")
	fileName := fmt.Sprintf("homelab-ow-backup-%s.tar.gz", stamp)
	remoteTmp := "/tmp/" + fileName

	// 无论成败均执行远端 rm -f 清理临时备份包
	defer func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanCancel()
		_, _, _ = sess.RunCommand(cleanCtx, fmt.Sprintf("rm -f '%s'", escapeSingleQuoted(remoteTmp)))
	}()

	// 2. 执行 sysupgrade -b（超时 60s）
	bkCtx, bkCancel := context.WithTimeout(ctx, DefaultSSHBackupTimeout)
	_, stderr, err := sess.RunCommand(bkCtx, fmt.Sprintf("sysupgrade -b '%s'", escapeSingleQuoted(remoteTmp)))
	bkCancel()
	if err != nil {
		return nil, fmt.Errorf("远端 sysupgrade -b 失败: %w (%s)", err, SanitizeText(strings.TrimSpace(stderr)))
	}

	// 3. 流式拉取（上限 256 MiB）
	dlCtx, dlCancel := context.WithTimeout(ctx, DefaultSSHBackupTimeout)
	data, err := sess.ReadRemoteFile(dlCtx, remoteTmp, MaxBackupDownloadBytes)
	dlCancel()
	if err != nil {
		return nil, fmt.Errorf("拉取远端备份包失败: %w", err)
	}
	if len(data) == 0 {
		return nil, errors.New("拉取的远端备份包为空（0 字节）")
	}

	// 4. 写入 .part -> SHA-256 -> atomic rename (0600) + sidecar
	if err := os.MkdirAll(backupsDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建备份目录失败: %w", err)
	}
	finalPath := filepath.Join(backupsDir, fileName)
	partPath := finalPath + ".part"
	if err := os.WriteFile(partPath, data, 0o600); err != nil {
		_ = os.Remove(partPath)
		return nil, fmt.Errorf("写入临时备份文件失败: %w", err)
	}
	sumBytes := sha256.Sum256(data)
	sumHex := hex.EncodeToString(sumBytes[:])
	if err := os.Rename(partPath, finalPath); err != nil {
		_ = os.Remove(partPath)
		return nil, fmt.Errorf("原子落盘备份文件失败: %w", err)
	}
	_ = os.Chmod(finalPath, 0o600)
	_ = osadapter.WriteFileAtomic(finalPath+".sha256", []byte(sumHex+"\n"), 0o600)

	return &LiveBackupResult{
		DryRun:             false,
		HostKeyFingerprint: sess.HostKeyFingerprint(),
		BackupFilePath:     finalPath,
		SizeBytes:          int64(len(data)),
		SHA256:             sumHex,
		PresentPaths:       present,
		Warnings:           warnings,
		Summary:            fmt.Sprintf("备份成功：%s（%d 字节，SHA256=%s）", fileName, len(data), sumHex[:16]),
	}, nil
}
