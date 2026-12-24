package storage

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	stdpath "path"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
)

const (
	DefaultSMBConfPath    = "/etc/samba/smb.conf"
	DefaultNFSExportsPath = "/etc/exports.d/50-homelab.exports"
	SMBManagedBegin       = "# BEGIN HOMELAB-OS MANAGED"
	SMBManagedEnd         = "# END HOMELAB-OS MANAGED"
)

// ShareManager 托管 Samba（成对注释块）与 NFS（独立 /etc/exports.d/50-homelab.exports）。
type ShareManager struct {
	smbConfPath    string
	nfsExportsPath string
	adapter        osadapter.OSAdapter
}

// NewShareManager 创建 ShareManager 实例。
func NewShareManager(smbConfPath, nfsExportsPath string, adapter osadapter.OSAdapter) *ShareManager {
	if strings.TrimSpace(smbConfPath) == "" {
		smbConfPath = DefaultSMBConfPath
	}
	if strings.TrimSpace(nfsExportsPath) == "" {
		nfsExportsPath = DefaultNFSExportsPath
	}
	return &ShareManager{
		smbConfPath:    stdpath.Clean(smbConfPath),
		nfsExportsPath: stdpath.Clean(nfsExportsPath),
		adapter:        adapter,
	}
}

// ValidateShare 校验单条共享配置：名称、协议、POSIX 路径范围（无注入字符）以及 NFS CIDR。
func ValidateShare(sh state.StorageShare) (state.StorageShare, error) {
	if !poolNameRegex.MatchString(sh.Name) {
		return sh, fmt.Errorf("%w: 非法共享名 %q", ErrInvalidShareSpec, sh.Name)
	}

	proto := strings.ToLower(strings.TrimSpace(sh.Protocol))
	if proto != "smb" && proto != "nfs" {
		return sh, fmt.Errorf("%w: 不支持的共享协议 %q（仅支持 smb 或 nfs）", ErrInvalidShareSpec, sh.Protocol)
	}
	sh.Protocol = proto

	cleanPath, err := ValidateMountpoint(sh.Path)
	if err != nil {
		return sh, fmt.Errorf("%w: 共享路径校验失败: %v", ErrInvalidShareSpec, err)
	}
	sh.Path = cleanPath

	if proto == "nfs" && strings.TrimSpace(sh.AllowedCIDR) != "" {
		cidr := strings.TrimSpace(sh.AllowedCIDR)
		if strings.ContainsAny(cidr, " \t\r\n\"'") {
			return sh, fmt.Errorf("%w: NFS allowed_cidr 包含非法字符", ErrInvalidShareSpec)
		}
		if _, err := netip.ParsePrefix(cidr); err != nil {
			return sh, fmt.Errorf("%w: 非法 NFS allowed_cidr %q: %v", ErrInvalidShareSpec, cidr, err)
		}
		sh.AllowedCIDR = cidr
	}
	return sh, nil
}

// RenderShareConfigs 渲染 Samba 托管片段与 NFS 独立 drop-in 内容。
func RenderShareConfigs(shares []state.StorageShare) (smbBlock string, nfsContent string, err error) {
	var smbBuf, nfsBuf strings.Builder
	seenNames := make(map[string]struct{}, len(shares))

	for _, raw := range shares {
		sh, vErr := ValidateShare(raw)
		if vErr != nil {
			return "", "", vErr
		}
		key := sh.Protocol + ":" + sh.Name
		if _, dup := seenNames[key]; dup {
			return "", "", fmt.Errorf("%w: 共享 %s 重复定义", ErrInvalidShareSpec, key)
		}
		seenNames[key] = struct{}{}

		switch sh.Protocol {
		case "smb":
			readOnly := "no"
			if sh.ReadOnly {
				readOnly = "yes"
			}
			fmt.Fprintf(&smbBuf, "[%s]\n  path = %s\n  browseable = yes\n  read only = %s\n\n", sh.Name, sh.Path, readOnly)
		case "nfs":
			client := sh.AllowedCIDR
			if client == "" {
				client = "*"
			}
			mode := "rw"
			if sh.ReadOnly {
				mode = "ro"
			}
			fmt.Fprintf(&nfsBuf, "%s %s(%s,sync,no_subtree_check)\n", sh.Path, client, mode)
		}
	}

	if smbBuf.Len() > 0 {
		smbBlock = SMBManagedBegin + "\n" + strings.TrimRight(smbBuf.String(), "\n") + "\n" + SMBManagedEnd + "\n"
	}
	if nfsBuf.Len() > 0 {
		nfsContent = "# HOMELAB-OS MANAGED NFS EXPORTS\n" + nfsBuf.String()
	}
	return smbBlock, nfsContent, nil
}

// MergeSMBManagedBlock 仅替换 smb.conf 中合法成对的 BEGIN/END 托管片段，完整保留宿主机原有配置。
// 若标记缺失一半、出现多次或顺序颠倒，立即返回 ErrCorruptManagedBlock 拒绝覆盖。
func MergeSMBManagedBlock(existing, managedBlock string) (string, error) {
	beginCount := strings.Count(existing, SMBManagedBegin)
	endCount := strings.Count(existing, SMBManagedEnd)

	if beginCount == 0 && endCount == 0 {
		if managedBlock == "" {
			return existing, nil
		}
		if existing == "" {
			return managedBlock, nil
		}
		if !strings.HasSuffix(existing, "\n") {
			existing += "\n"
		}
		return existing + "\n" + managedBlock, nil
	}

	if beginCount != 1 || endCount != 1 {
		return "", fmt.Errorf("%w: BEGIN 出现 %d 次，END 出现 %d 次", ErrCorruptManagedBlock, beginCount, endCount)
	}

	beginIdx := strings.Index(existing, SMBManagedBegin)
	endIdx := strings.Index(existing, SMBManagedEnd)
	if endIdx < beginIdx {
		return "", fmt.Errorf("%w: END 标记出现在 BEGIN 标记之前", ErrCorruptManagedBlock)
	}

	endAfter := endIdx + len(SMBManagedEnd)
	if endAfter < len(existing) && existing[endAfter] == '\n' {
		endAfter++
	}

	prefix := existing[:beginIdx]
	suffix := existing[endAfter:]
	return prefix + managedBlock + suffix, nil
}

func (m *ShareManager) readExistingSMB() (string, error) {
	data, err := m.adapter.ReadFile(m.smbConfPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || m.adapter.IsDryRun() {
			return "", nil
		}
		return "", fmt.Errorf("读取 %s 失败: %w", m.smbConfPath, err)
	}
	return string(data), nil
}

// Preview 预览即将写入的 Samba 托管块与 NFS drop-in 配置。
func (m *ShareManager) Preview(ctx context.Context, shares []state.StorageShare) (*SharePreview, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	smbBlock, nfsContent, err := RenderShareConfigs(shares)
	if err != nil {
		return nil, err
	}
	existingSMB, err := m.readExistingSMB()
	if err != nil {
		return nil, err
	}
	mergedSMB, err := MergeSMBManagedBlock(existingSMB, smbBlock)
	if err != nil {
		return nil, err
	}

	var cmds []string
	if smbBlock != "" || strings.Contains(existingSMB, SMBManagedBegin) {
		cmds = append(cmds, "systemctl reload smbd")
	}
	if nfsContent != "" {
		cmds = append(cmds, "exportfs -ra")
	}
	if cmds == nil {
		cmds = []string{}
	}

	return &SharePreview{
		SMBConfPath:    m.smbConfPath,
		SMBContent:     mergedSMB,
		NFSExportsPath: m.nfsExportsPath,
		NFSContent:     nfsContent,
		Commands:       cmds,
	}, nil
}

// Apply 原子更新 Samba 托管块与 NFS 独立 drop-in 文件，并重载对应服务。
func (m *ShareManager) Apply(ctx context.Context, shares []state.StorageShare) (*SharePreview, error) {
	prev, err := m.Preview(ctx, shares)
	if err != nil {
		return nil, err
	}

	if err := m.adapter.WriteFileAtomic(m.smbConfPath, []byte(prev.SMBContent), 0o644); err != nil {
		return nil, fmt.Errorf("原子写入 %s 失败: %w", m.smbConfPath, err)
	}
	if _, stderr, err := m.adapter.RunCommand(ctx, "systemctl", "reload", "smbd"); err != nil {
		return nil, fmt.Errorf("执行 systemctl reload smbd 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}

	if prev.NFSContent != "" {
		if err := m.adapter.WriteFileAtomic(m.nfsExportsPath, []byte(prev.NFSContent), 0o644); err != nil {
			return nil, fmt.Errorf("原子写入 %s 失败: %w", m.nfsExportsPath, err)
		}
	} else {
		_ = m.adapter.RemoveFile(m.nfsExportsPath)
	}
	if _, stderr, err := m.adapter.RunCommand(ctx, "exportfs", "-ra"); err != nil {
		return nil, fmt.Errorf("执行 exportfs -ra 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}

	return prev, nil
}

// Rollback 清空 Samba 托管块（完整保留宿主机原内容）并移除独立 NFS drop-in，随后重载服务。
func (m *ShareManager) Rollback(ctx context.Context) error {
	existingSMB, err := m.readExistingSMB()
	if err != nil {
		return err
	}
	cleanedSMB, err := MergeSMBManagedBlock(existingSMB, "")
	if err != nil {
		return err
	}

	if cleanedSMB != existingSMB {
		if err := m.adapter.WriteFileAtomic(m.smbConfPath, []byte(cleanedSMB), 0o644); err != nil {
			return fmt.Errorf("回滚写入 %s 失败: %w", m.smbConfPath, err)
		}
		if _, stderr, err := m.adapter.RunCommand(ctx, "systemctl", "reload", "smbd"); err != nil {
			return fmt.Errorf("回滚执行 systemctl reload smbd 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
		}
	}

	if err := m.adapter.RemoveFile(m.nfsExportsPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("移除 %s 失败: %w", m.nfsExportsPath, err)
	}
	if _, stderr, err := m.adapter.RunCommand(ctx, "exportfs", "-ra"); err != nil {
		return fmt.Errorf("回滚执行 exportfs -ra 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}
	return nil
}
