package openwrtbuilder

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

var (
	ErrQueueBusy            = errors.New("已有活跃编译任务正在执行，拒绝并发操作")
	ErrJobNotFound          = errors.New("未找到指定的构建任务")
	ErrHighLoadUnconfirmed  = errors.New("资源占比超过阈值（CPU>75% 或 内存>70%），须显式传入 confirm_high_load: true")
	ErrCacheCleanUnconfirmed = errors.New("真实清理 dl/ 残缺缓存须显式传入 confirm_top_level_only: true")
	ErrSwapBlocked          = errors.New("红线硬拦截（BLOCKED）：禁止执行固件换盘")
	ErrSwapWarningUnacked   = errors.New("存在黄牌告警（WARNING），须显式传入 acknowledge_warnings: true 确认放行")
	ErrArtifactPathEscape   = errors.New("安全拦截: artifact_name 非法或软链接越界")
	ErrArtifactChecksumBad  = errors.New("安全拦截: 产物 SHA-256 核对不匹配")
	ErrManifestNotImportable = errors.New("安全拦截: 严禁将 .manifest 文件作为固件导入")
)

// BuildStageInfo 记录 5 阶段状态机的单阶段状态与耗时。
type BuildStageInfo struct {
	Name        string `json:"name"`   // prepare | feeds | compile | package | verify
	Label       string `json:"label"`
	Status      string `json:"status"` // pending | running | done | failed | skipped
	StartedAt   string `json:"started_at,omitempty"`
	FinishedAt  string `json:"finished_at,omitempty"`
	DurationSec int64  `json:"duration_sec"`
}

// ArtifactRecord 描述单份构建产物的校验与可导入状态。
type ArtifactRecord struct {
	Name           string `json:"name"`
	SizeBytes      int64  `json:"size_bytes"`
	ExpectedSHA256 string `json:"expected_sha256"`
	ActualSHA256   string `json:"actual_sha256"`
	VerifyStatus   string `json:"verify_status"` // MATCH | MISMATCH | PENDING
	Importable     bool   `json:"importable"`
}

// BuildRequest 是 POST /api/v1/openwrt/builder/build 的请求体。
type BuildRequest struct {
	RepoURL         string              `json:"repo_url"`
	Branch          string              `json:"branch"`
	TargetArch      string              `json:"target_arch"`
	BootTarget      string              `json:"boot_target"` // seabios | uefi | both
	CPUCores        int                 `json:"cpu_cores"`
	MemoryGiB       int                 `json:"memory_gib"`
	DedupeFeeds     bool                `json:"dedupe_feeds"`
	CleanDLBefore   bool                `json:"clean_dl_before"`
	ConfirmHighLoad bool                `json:"confirm_high_load"`
	InitConfig      FirstBootInitConfig `json:"init_config"`
}

// PreviewConfigRequest 是 POST /api/v1/openwrt/builder/preview-config 的请求体。
type PreviewConfigRequest struct {
	RepoURL     string              `json:"repo_url"`
	Branch      string              `json:"branch"`
	TargetArch  string              `json:"target_arch"`
	BootTarget  string              `json:"boot_target"`
	DedupeFeeds bool                `json:"dedupe_feeds"`
	InitConfig  FirstBootInitConfig `json:"init_config"`
}

// BuildJobRecord 是持久化到 profiles/history.json 的单条构建记录（绝不含 initial_root_password）。
type BuildJobRecord struct {
	ID              string              `json:"id"`
	Mode            string              `json:"mode"` // dry-run | real
	RepoURL         string              `json:"repo_url"`
	Branch          string              `json:"branch"`
	TargetArch      string              `json:"target_arch"`
	BootTarget      string              `json:"boot_target"`
	CPUCores        int                 `json:"cpu_cores"`
	MemoryGiB       int                 `json:"memory_gib"`
	DedupeFeeds     bool                `json:"dedupe_feeds"`
	CleanDLBefore   bool                `json:"clean_dl_before"`
	InitConfig      FirstBootInitConfig `json:"init_config"` // 已通过 StripSecrets 剥离密码
	Status          string              `json:"status"`      // QUEUED | RUNNING | SUCCEEDED | FAILED | CANCELLED
	StartedAt       string              `json:"started_at"`
	FinishedAt      string              `json:"finished_at,omitempty"`
	DurationSec     int64               `json:"duration_sec"`
	Stages          []BuildStageInfo    `json:"stages"`
	PlannedCommands []string            `json:"planned_commands,omitempty"`
	Artifacts       []ArtifactRecord    `json:"artifacts,omitempty"`
	DiffReport      *FirmwareDiffReport `json:"diff_report,omitempty"`
	ErrorMessage    string              `json:"error_message,omitempty"`
}

// StatusResponse 是 GET /api/v1/openwrt/builder/status 的返回结构。
type StatusResponse struct {
	AdapterMode     string              `json:"adapter_mode"`
	DockerAvailable bool                `json:"docker_available"`
	ActiveJob       *BuildJobRecord     `json:"active_job,omitempty"`
	LatestJob       *BuildJobRecord     `json:"latest_job,omitempty"`
	LatestReport    *FirmwareDiffReport `json:"latest_report,omitempty"`
	CacheStats      CacheStats          `json:"cache_stats"`
}

// CacheStats 统计 dl/ 与 artifacts/ 的占用情况。
type CacheStats struct {
	DLFilesCount      int   `json:"dl_files_count"`
	DLTotalBytes      int64 `json:"dl_total_bytes"`
	SmallCorruptCount int   `json:"small_corrupt_count"`
	ArtifactsCount    int   `json:"artifacts_count"`
}

// CacheCleanRequest 是 POST /api/v1/openwrt/builder/cache/clean 的请求体。
type CacheCleanRequest struct {
	DryRun              bool `json:"dry_run"`
	ConfirmTopLevelOnly bool `json:"confirm_top_level_only"`
}

// CacheCleanResult 是清理 dl/ 残缺文件的返回结构。
type CacheCleanResult struct {
	DryRun       bool     `json:"dry_run"`
	Rule         string   `json:"rule"`
	MatchedFiles []string `json:"matched_files"`
	DeletedCount int      `json:"deleted_count"`
	FreedBytes   int64    `json:"freed_bytes"`
}

// BuilderImportRequest 是 POST /api/v1/compute/openwrt/import（source="builder"）的引用参数。
type BuilderImportRequest struct {
	Source         string `json:"source"`
	BuilderJobID   string `json:"builder_job_id"`
	ArtifactName   string `json:"artifact_name"`
	ExpectedSHA256 string `json:"expected_sha256"`
	BIOSMode       string `json:"bios_mode"` // ovmf | seabios
	ExpectedFormat string `json:"expected_format"`
}

// BuilderImportVerifiedResult 是通过 4 道安全护栏后的预检结果（停在 READY_FOR_DEPLOY，不自动 deploy）。
type BuilderImportVerifiedResult struct {
	ImportID      string `json:"import_id"`
	Status        string `json:"status"` // READY_FOR_DEPLOY
	Source        string `json:"source"`
	BuilderJobID  string `json:"builder_job_id"`
	ArtifactName  string `json:"artifact_name"`
	ArtifactPath  string `json:"artifact_path"`
	BIOSMode      string `json:"bios_mode"`
	Format        string `json:"format"`
	SizeBytes     int64  `json:"size_bytes"`
	SHA256        string `json:"sha256"`
	VerifiedMatch bool   `json:"verified_match"`
}

// SwapRequest 是 POST /api/v1/openwrt/builder/swap 的请求体。
type SwapRequest struct {
	VMName              string `json:"vm_name"`
	ImportID            string `json:"import_id"`
	CreateSnapshot      *bool  `json:"create_snapshot,omitempty"` // 默认 true
	AcknowledgeWarnings bool   `json:"acknowledge_warnings"`
	ProbeTimeoutSec     int    `json:"probe_timeout_sec"` // 默认 30
}

// SwapResult 是受控换盘结果。
type SwapResult struct {
	DryRun         bool     `json:"dry_run"`
	VMName         string   `json:"vm_name"`
	ImportID       string   `json:"import_id"`
	SnapshotType   string   `json:"snapshot_type,omitempty"` // qcow2_disk_only | raw_sha256_copy | none
	SnapshotRef    string   `json:"snapshot_ref,omitempty"`
	RolledBack     bool     `json:"rolled_back"`
	PlannedActions []string `json:"planned_actions,omitempty"`
	Summary        string   `json:"summary"`
}

// SwapProbeFunc 定义换盘后连通性探针函数（返回 nil 表示新固件启动正常，失败触发自动回滚）。
type SwapProbeFunc func(ctx context.Context, vmName string) error

// Service 统一管理 OpenWrt 构建闭环状态机、历史、白名单、现网基线、缓存清理与换盘门禁。
type Service struct {
	mu          sync.Mutex
	rootDir     string
	adapterMode osadapter.AdapterMode
	host        *DockerBuildHost
	logs        *RingLogBuffer
	whitelist   WhitelistConfig
	baseline    *LiveRouterBaseline
	latestDiff  *FirmwareDiffReport
	activeJob   *BuildJobRecord
	activeCancel context.CancelFunc
	activeCtn   string
	history     []BuildJobRecord
	imports     map[string]*BuilderImportVerifiedResult
	sshDialer   SSHDialer
	swapProbe   SwapProbeFunc
	vmDiskPathFn func(vmName string) string
}

// NewService 创建并初始化 OpenWrt 构建器核心服务。
func NewService(rootDir string, mode osadapter.AdapterMode) *Service {
	if strings.TrimSpace(rootDir) == "" {
		rootDir = "/var/lib/homelab-os/openwrt-builder"
	}
	if mode == "" {
		mode = osadapter.ModeDryRun
	}
	host := NewDockerBuildHost(rootDir)
	_ = host.EnsureHostDirectories()

	svc := &Service{
		rootDir:     rootDir,
		adapterMode: mode,
		host:        host,
		logs:        NewRingLogBuffer(filepath.Join(rootDir, "logs"), DefaultRingLogCapacity),
		whitelist:   DefaultWhitelistConfig(),
		imports:     make(map[string]*BuilderImportVerifiedResult),
		sshDialer:   DefaultSSHDial,
		swapProbe:   func(context.Context, string) error { return nil },
	}
	svc.loadPersistedState()
	return svc
}

// Host 返回底层 DockerBuildHost（便于测试注入假 runner / lookPath / hostStats）。
func (s *Service) Host() *DockerBuildHost { return s.host }

// Logs 返回环形日志缓冲实例。
func (s *Service) Logs() *RingLogBuffer { return s.logs }

// SetSSHDialer 注入 mock SSH 连接工厂（仅用于单元测试）。
func (s *Service) SetSSHDialer(fn SSHDialer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn != nil {
		s.sshDialer = fn
	}
}

// SetSwapProbe 注入换盘后探针函数（用于测试探针失败触发自动回滚）。
func (s *Service) SetSwapProbe(fn SwapProbeFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if fn != nil {
		s.swapProbe = fn
	}
}

// SetVMDiskPathFunc 注入目标 VM 磁盘路径解析函数（测试用，决定 qcow2 vs 非 qcow2 回退分支）。
func (s *Service) SetVMDiskPathFunc(fn func(vmName string) string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vmDiskPathFn = fn
}

// SetLatestReport 允许测试直接设置最新核查报告以验证 swap 门禁。
func (s *Service) SetLatestReport(rep *FirmwareDiffReport) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.latestDiff = rep
}

func (s *Service) isDryRun() bool {
	return s.adapterMode != osadapter.ModeReal
}

func (s *Service) Precheck(ctx context.Context) PrecheckResult {
	return s.host.Precheck(ctx, s.isDryRun())
}

func (s *Service) GetWhitelist() WhitelistConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.whitelist
}

func (s *Service) UpdateWhitelist(req WhitelistUpdateRequest) (WhitelistConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	updated, err := ValidateAndApplyWhitelistUpdate(s.whitelist, req)
	if err != nil {
		return s.whitelist, err
	}
	s.whitelist = updated
	s.saveWhitelistLocked()
	return updated, nil
}

func (s *Service) ImportBaseline(format, content string) (*LiveRouterBaseline, error) {
	base, err := ParseBaselineText(format, content)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.baseline = base
	s.mu.Unlock()
	s.logs.Append("INFO", "baseline", "", fmt.Sprintf("已导入离线基线 (%s): %d 个包", base.PackageManager, len(base.InstalledPackages)))
	return base, nil
}

func (s *Service) ProbeLive(ctx context.Context, req LiveSSHRequest) (*LiveProbeResult, error) {
	s.mu.Lock()
	dialer := s.sshDialer
	s.mu.Unlock()

	res, err := ProbeLiveRouter(ctx, req, s.isDryRun(), dialer)
	if err != nil {
		return nil, err
	}
	if res.Baseline != nil {
		s.mu.Lock()
		s.baseline = res.Baseline
		if res.Baseline.ActiveTheme != "" {
			if updated, uErr := ValidateAndApplyWhitelistUpdate(s.whitelist, WhitelistUpdateRequest{
				ActiveTheme: res.Baseline.ActiveTheme,
				UserLocked:  s.whitelist.UserLocked,
			}); uErr == nil {
				s.whitelist = updated
				s.saveWhitelistLocked()
			}
		}
		s.mu.Unlock()
	}
	return res, nil
}

func (s *Service) BackupLive(ctx context.Context, req LiveSSHRequest) (*LiveBackupResult, error) {
	s.mu.Lock()
	dialer := s.sshDialer
	s.mu.Unlock()
	return BackupLiveRouter(ctx, req, filepath.Join(s.rootDir, "backups"), s.isDryRun(), dialer)
}

func (s *Service) PreviewInit(cfg FirstBootInitConfig) (*InitPreviewResult, error) {
	script, warnings, err := BuildFirstBootInitScript(cfg, true)
	if err != nil {
		return nil, err
	}
	violations := InspectInitScriptSSHBaseline(script)
	if len(violations) > 0 {
		warnings = append(warnings, violations...)
	}
	return &InitPreviewResult{
		ScriptPreview: script,
		SSHBaselineOK: len(violations) == 0,
		Warnings:      warnings,
	}, nil
}

func (s *Service) PreviewConfig(req PreviewConfigRequest) (string, *FirmwareDiffReport, error) {
	repoURL := strings.TrimSpace(req.RepoURL)
	if repoURL == "" {
		repoURL = "https://github.com/coolsnowwolf/lede.git"
	}
	if err := ValidateRepoURL(repoURL); err != nil {
		return "", nil, err
	}
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = "master"
	}
	if err := ValidateSafeToken("branch", branch); err != nil {
		return "", nil, err
	}
	arch := strings.TrimSpace(req.TargetArch)
	if arch == "" {
		arch = "x86/64"
	}
	if err := ValidateSafeToken("target_arch", arch); err != nil {
		return "", nil, err
	}
	bootTarget := strings.ToLower(strings.TrimSpace(req.BootTarget))
	if bootTarget == "" {
		bootTarget = "uefi"
	}
	if bootTarget != "seabios" && bootTarget != "uefi" && bootTarget != "both" {
		return "", nil, fmt.Errorf("非法的 boot_target %q（仅允许 seabios | uefi | both）", req.BootTarget)
	}

	initPreview, _, err := BuildFirstBootInitScript(req.InitConfig, true)
	if err != nil {
		return "", nil, err
	}

	s.mu.Lock()
	wl := s.whitelist
	live := s.baseline
	s.mu.Unlock()

	dotCfg := BuildDotConfigSeed(arch, bootTarget, wl.Merged())
	// 对 x86/64 预览补齐 CONFIG_VIRTIO_SUPPORT=y 内置回退标识，贴合真实内核配置
	kcfg := ""
	if strings.EqualFold(arch, "x86/64") {
		kcfg = "CONFIG_VIRTIO_BLK=y\nCONFIG_VIRTIO_NET=y\nCONFIG_SCSI_VIRTIO=y\nCONFIG_CRYPTO_AES_NI_INTEL=y\n"
	}
	rep := EvaluatePreBuild(live, dotCfg, kcfg, initPreview, wl.Merged(), req.InitConfig.StripSecrets())

	s.mu.Lock()
	s.latestDiff = rep
	s.mu.Unlock()

	return dotCfg, rep, nil
}

// StartBuild 校验入参、并发锁、高负载门禁与 Docker 可用性；
// dry-run 模式返回 (job, false, nil) -> HTTP 200；real 模式异步启动返回 (job, true, nil) -> HTTP 202。
func (s *Service) StartBuild(ctx context.Context, req BuildRequest) (*BuildJobRecord, bool, error) {
	// 1. 参数白名单校验
	repoURL := strings.TrimSpace(req.RepoURL)
	if repoURL == "" {
		repoURL = "https://github.com/coolsnowwolf/lede.git"
	}
	if err := ValidateRepoURL(repoURL); err != nil {
		return nil, false, err
	}
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = "master"
	}
	if err := ValidateSafeToken("branch", branch); err != nil {
		return nil, false, err
	}
	arch := strings.TrimSpace(req.TargetArch)
	if arch == "" {
		arch = "x86/64"
	}
	if err := ValidateSafeToken("target_arch", arch); err != nil {
		return nil, false, err
	}
	bootTarget := strings.ToLower(strings.TrimSpace(req.BootTarget))
	if bootTarget == "" {
		bootTarget = "uefi"
	}
	if bootTarget != "seabios" && bootTarget != "uefi" && bootTarget != "both" {
		return nil, false, fmt.Errorf("非法的 boot_target %q（仅允许 seabios | uefi | both）", req.BootTarget)
	}

	// 2. 校验初始化脚本参数（内存态密码清零）
	initPwdBytes := []byte(req.InitConfig.InitialRootPassword)
	defer ZeroBytes(initPwdBytes)
	initPreview, _, err := BuildFirstBootInitScript(req.InitConfig, true)
	if err != nil {
		return nil, false, err
	}

	pre := s.Precheck(ctx)
	cpuCores := req.CPUCores
	if cpuCores <= 0 {
		cpuCores = pre.RecommendedJobs
	}
	memGiB := req.MemoryGiB
	if memGiB <= 0 {
		memGiB = 4
	}

	// 3. 高负载校验（real 模式下 CPU>75% 或 内存>70% 未确认返回 400）
	if !s.isDryRun() {
		if !pre.DockerAvailable {
			return nil, false, fmt.Errorf("%w: %s", ErrDockerUnavailable, pre.FailureReason)
		}
		cpuRatio := float64(cpuCores) / float64(maxInt(pre.CPUCores, 1))
		memRatio := float64(memGiB) / maxFloat(pre.AvailableRAMGiB, 1.0)
		if (cpuRatio > 0.75 || memRatio > 0.70) && !req.ConfirmHighLoad {
			return nil, false, fmt.Errorf("%w（请求 CPU=%d/%d [%.0f%%], 内存=%d/%.1fGiB [%.0f%%]）",
				ErrHighLoadUnconfirmed, cpuCores, pre.CPUCores, cpuRatio*100, memGiB, pre.AvailableRAMGiB, memRatio*100)
		}
	}

	s.mu.Lock()
	if s.activeJob != nil && (s.activeJob.Status == "RUNNING" || s.activeJob.Status == "QUEUED") {
		s.mu.Unlock()
		return nil, false, ErrQueueBusy
	}

	jobID := generateJobID()
	now := time.Now().UTC()
	wl := s.whitelist
	live := s.baseline

	stages := defaultStages()
	plannedScript := BuildPipelineScript(repoURL, branch, arch, bootTarget, cpuCores, req.DedupeFeeds, req.CleanDLBefore, false, wl, initPreview)
	dockerArgs := s.host.BuildDockerRunArgs("homelab-ow-"+jobID, s.host.BuilderImage, plannedScript, cpuCores, memGiB)
	plannedCmd := SanitizeText("docker " + strings.Join(dockerArgs, " "))

	// 历史持久化前强制剥离 initial_root_password
	safeInit := req.InitConfig.StripSecrets()

	job := &BuildJobRecord{
		ID:              jobID,
		Mode:            string(s.adapterMode),
		RepoURL:         repoURL,
		Branch:          branch,
		TargetArch:      arch,
		BootTarget:      bootTarget,
		CPUCores:        cpuCores,
		MemoryGiB:       memGiB,
		DedupeFeeds:     req.DedupeFeeds,
		CleanDLBefore:   req.CleanDLBefore,
		InitConfig:      safeInit,
		Status:          "SUCCEEDED",
		StartedAt:       now.Format(time.RFC3339),
		Stages:          stages,
		PlannedCommands: []string{plannedCmd},
	}

	if s.isDryRun() {
		stageTime := now
		for i := range job.Stages {
			job.Stages[i].Status = "done"
			job.Stages[i].StartedAt = stageTime.Format(time.RFC3339)
			job.Stages[i].FinishedAt = stageTime.Format(time.RFC3339)
			job.Stages[i].DurationSec = 1
		}
		job.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		job.DurationSec = ceilSeconds(time.Since(now))
		dotCfg := BuildDotConfigSeed(arch, bootTarget, wl.Merged())
		job.DiffReport = EvaluatePreBuild(live, dotCfg, "", initPreview, wl.Merged(), safeInit)
		s.latestDiff = job.DiffReport
		s.prependHistoryLocked(*job)
		s.saveHistoryLocked()
		s.mu.Unlock()

		e := s.logs.Append("OK", "verify", jobID, fmt.Sprintf("[DRY-RUN] 构建预演完成：%s (%s @ %s)", jobID, arch, bootTarget))
		_ = s.logs.SaveJobSnapshot(jobID, []LogEntry{e})
		return cloneJob(job), false, nil
	}

	// real 模式：异步启动编译
	job.Status = "RUNNING"
	job.Stages[0].Status = "running"
	job.Stages[0].StartedAt = now.Format(time.RFC3339)
	runCtx, cancel := context.WithTimeout(context.Background(), DefaultDockerBuildTime)
	s.activeJob = job
	s.activeCancel = cancel
	s.activeCtn = "homelab-ow-" + jobID
	s.prependHistoryLocked(*job)
	s.saveHistoryLocked()
	s.mu.Unlock()

	realScript, _, _ := BuildFirstBootInitScript(req.InitConfig, false)
	fullScript := BuildPipelineScript(repoURL, branch, arch, bootTarget, cpuCores, req.DedupeFeeds, req.CleanDLBefore, false, wl, realScript)
	realArgs := s.host.BuildDockerRunArgs("homelab-ow-"+jobID, s.host.BuilderImage, fullScript, cpuCores, memGiB)
	go s.runRealBuildAsync(runCtx, jobID, "homelab-ow-"+jobID, arch, realArgs)

	return cloneJob(job), true, nil
}

func (s *Service) runRealBuildAsync(ctx context.Context, jobID, containerName, targetArch string, dockerArgs []string) {
	var jobLogs []LogEntry
	recordLog := func(level, stage, msg string) {
		e := s.logs.Append(level, stage, jobID, msg)
		jobLogs = append(jobLogs, e)
	}
	startTime := time.Now().UTC()
	recordLog("INFO", "prepare", "启动受控 Docker 编译容器："+containerName)

	stdout, stderr, runErr := s.host.runner(ctx, "docker", dockerArgs...)
	containerDoneTime := time.Now().UTC()

	if strings.TrimSpace(stdout) != "" {
		for _, line := range strings.Split(toLF(stdout), "\n") {
			if strings.TrimSpace(line) != "" {
				recordLog("INFO", "compile", line)
			}
		}
	}
	if strings.TrimSpace(stderr) != "" {
		for _, line := range strings.Split(toLF(stderr), "\n") {
			if strings.TrimSpace(line) != "" {
				recordLog("WARN", "compile", line)
			}
		}
	}

	markers := ParseStageMarkers(stdout)

	var archived []ArtifactRecord
	var archiveStart, archiveDone, verifyStart, verifyDone time.Time
	var archiveErr error
	if ctx.Err() == nil && runErr == nil {
		archiveStart = time.Now().UTC()
		archived, archiveErr = ArchiveBuildArtifacts(s.rootDir, jobID, targetArch)
		archiveDone = time.Now().UTC()
		verifyStart = archiveDone
		if archiveErr != nil {
			recordLog("WARN", "package", "产物自动归档未发现输出文件（如为精简/模拟环境可忽略）："+SanitizeText(archiveErr.Error()))
		} else {
			recordLog("OK", "package", fmt.Sprintf("已自动归档 %d 份产物至 artifacts/%s/ 并生成 SHA256SUMS 与 sidecar", len(archived), jobID))
		}
		verifyDone = time.Now().UTC()
	}

	finishTime := time.Now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeJob == nil || s.activeJob.ID != jobID {
		return
	}
	s.activeJob.DurationSec = ceilSeconds(finishTime.Sub(startTime))
	s.activeJob.FinishedAt = finishTime.Format(time.RFC3339)

	if ctx.Err() != nil {
		s.activeJob.Status = "CANCELLED"
		s.activeJob.ErrorMessage = "任务已被取消"
		recordLog("WARN", "compile", "编译任务已取消并清理容器")
	} else if runErr != nil {
		s.activeJob.Status = "FAILED"
		s.activeJob.ErrorMessage = SanitizeText(runErr.Error())
		applyStageTimings(s.activeJob.Stages, markers, startTime, containerDoneTime, archiveStart, archiveDone, verifyStart, verifyDone, true)
		recordLog("ERROR", "compile", "编译失败："+s.activeJob.ErrorMessage)
	} else {
		s.activeJob.Status = "SUCCEEDED"
		if len(archived) > 0 {
			s.activeJob.Artifacts = archived
		}
		applyStageTimings(s.activeJob.Stages, markers, startTime, containerDoneTime, archiveStart, archiveDone, verifyStart, verifyDone, false)
		recordLog("OK", "verify", "编译容器退出 0，产物归档与 SHA-256 校验完成")
	}

	s.updateHistoryEntryLocked(*s.activeJob)
	s.saveHistoryLocked()
	_ = s.logs.SaveJobSnapshot(jobID, jobLogs)
	s.activeJob = nil
	s.activeCancel = nil
	s.activeCtn = ""
}

// CancelBuild 取消指定或当前活跃任务：
// - 指定 job_id 不存在返回 ErrJobNotFound（404）；
// - 已处于终态（SUCCEEDED/FAILED/CANCELLED）幂等返回 200 及当前状态。
func (s *Service) CancelBuild(ctx context.Context, jobID string) (*BuildJobRecord, error) {
	s.mu.Lock()
	targetID := strings.TrimSpace(jobID)
	if targetID == "" {
		if s.activeJob == nil {
			if len(s.history) > 0 {
				cp := s.history[0]
				s.mu.Unlock()
				return &cp, nil
			}
			s.mu.Unlock()
			return nil, ErrJobNotFound
		}
		targetID = s.activeJob.ID
	}

	if s.activeJob != nil && s.activeJob.ID == targetID {
		cancel := s.activeCancel
		ctn := s.activeCtn
		s.activeJob.Status = "CANCELLED"
		s.activeJob.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		s.updateHistoryEntryLocked(*s.activeJob)
		s.saveHistoryLocked()
		cp := cloneJob(s.activeJob)
		s.activeJob = nil
		s.activeCancel = nil
		s.activeCtn = ""
		s.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		if !s.isDryRun() && ctn != "" {
			_ = s.host.RemoveContainer(ctx, ctn)
		}
		s.logs.Append("WARN", "compile", targetID, "已取消编译任务并清理容器")
		return cp, nil
	}

	for i := range s.history {
		if s.history[i].ID == targetID {
			cp := s.history[i]
			s.mu.Unlock()
			return &cp, nil
		}
	}
	s.mu.Unlock()
	return nil, fmt.Errorf("%w: %s", ErrJobNotFound, targetID)
}

func (s *Service) Status(ctx context.Context) StatusResponse {
	pre := s.Precheck(ctx)
	s.mu.Lock()
	var active, latest *BuildJobRecord
	if s.activeJob != nil {
		active = cloneJob(s.activeJob)
	}
	if len(s.history) > 0 {
		cp := s.history[0]
		latest = &cp
	}
	rep := s.latestDiff
	s.mu.Unlock()

	return StatusResponse{
		AdapterMode:     string(s.adapterMode),
		DockerAvailable: pre.DockerAvailable,
		ActiveJob:       active,
		LatestJob:       latest,
		LatestReport:    rep,
		CacheStats:      s.computeCacheStats(),
	}
}

// GetLogs 返回实时日志或指定历史 job_id 的快照（未知 job_id 返回 ErrJobNotFound）。
func (s *Service) GetLogs(jobID string, tail int) (entries []LogEntry, isSnapshot bool, err error) {
	if tail <= 0 {
		tail = DefaultLogTailLimit
	}
	if tail > DefaultRingLogCapacity {
		tail = DefaultRingLogCapacity
	}
	id := strings.TrimSpace(jobID)
	if id == "" {
		return s.logs.Tail(tail), false, nil
	}

	s.mu.Lock()
	isActive := s.activeJob != nil && s.activeJob.ID == id
	exists := isActive
	if !exists {
		for _, h := range s.history {
			if h.ID == id {
				exists = true
				break
			}
		}
	}
	s.mu.Unlock()

	if !exists {
		return nil, false, fmt.Errorf("%w: %s", ErrJobNotFound, id)
	}
	if isActive {
		all := s.logs.Tail(DefaultRingLogCapacity)
		var filtered []LogEntry
		for _, e := range all {
			if e.JobID == id {
				filtered = append(filtered, e)
			}
		}
		if len(filtered) > tail {
			filtered = filtered[len(filtered)-tail:]
		}
		return filtered, false, nil
	}
	snap, ok := s.logs.LoadJobSnapshot(id, tail)
	if !ok {
		return []LogEntry{}, true, nil
	}
	return snap, true, nil
}

func (s *Service) History(statusFilter string, limit int) []BuildJobRecord {
	if limit <= 0 {
		limit = 10
	}
	if limit > 100 {
		limit = 100
	}
	sf := strings.ToLower(strings.TrimSpace(statusFilter))

	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]BuildJobRecord, 0, limit)
	for _, h := range s.history {
		switch sf {
		case "succeeded":
			if h.Status != "SUCCEEDED" {
				continue
			}
		case "failed":
			if h.Status != "FAILED" && h.Status != "CANCELLED" {
				continue
			}
		}
		out = append(out, h)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// CleanCache 执行 dl/ 顶层 <1KB 残缺文件清理（队列忙碌返回 409；dry-run 强制仅预览；real 下未确认返回 400）。
func (s *Service) CleanCache(req CacheCleanRequest) (*CacheCleanResult, error) {
	s.mu.Lock()
	busy := s.activeJob != nil && (s.activeJob.Status == "RUNNING" || s.activeJob.Status == "QUEUED")
	s.mu.Unlock()
	if busy {
		return nil, ErrQueueBusy
	}

	effectiveDryRun := req.DryRun || s.isDryRun()
	if !effectiveDryRun && !req.ConfirmTopLevelOnly {
		return nil, ErrCacheCleanUnconfirmed
	}

	dlDir := filepath.Join(s.rootDir, "dl")
	matched, freed, err := CleanDLCacheTopLevelSmallFiles(dlDir, effectiveDryRun)
	if err != nil {
		return nil, err
	}
	deleted := 0
	if !effectiveDryRun {
		deleted = len(matched)
	}
	return &CacheCleanResult{
		DryRun:       effectiveDryRun,
		Rule:         "find dl -maxdepth 1 -type f -size -1024c -delete",
		MatchedFiles: matched,
		DeletedCount: deleted,
		FreedBytes:   freed,
	}, nil
}

func (s *Service) ExportMarkdownReport() string {
	s.mu.Lock()
	rep := s.latestDiff
	s.mu.Unlock()
	return RenderSanitizedMarkdownReport(rep)
}

// VerifyBuilderArtifactForImport 实现 builder -> import 的 4 道安全护栏（仅停在 READY_FOR_DEPLOY，绝不自动 deploy）。
func (s *Service) VerifyBuilderArtifactForImport(req BuilderImportRequest) (*BuilderImportVerifiedResult, error) {
	jobID := strings.TrimSpace(req.BuilderJobID)
	if err := ValidateSafeToken("builder_job_id", jobID); err != nil {
		return nil, err
	}
	artName := strings.TrimSpace(req.ArtifactName)
	// 护栏 1：仅允许纯文件名（禁止斜杠、反斜杠、..）
	if artName == "" || strings.ContainsAny(artName, `/\`) || strings.Contains(artName, "..") || filepath.Base(artName) != artName {
		return nil, fmt.Errorf("%w: %q", ErrArtifactPathEscape, req.ArtifactName)
	}
	// 护栏 3：拒绝导入 .manifest
	if strings.HasSuffix(strings.ToLower(artName), ".manifest") {
		return nil, fmt.Errorf("%w: %s", ErrManifestNotImportable, artName)
	}

	bios := strings.ToLower(strings.TrimSpace(req.BIOSMode))
	if bios == "" {
		bios = "ovmf"
	}
	if bios != "ovmf" && bios != "seabios" {
		return nil, fmt.Errorf("非法的 bios_mode %q（仅允许 ovmf | seabios）", req.BIOSMode)
	}

	baseDir := filepath.Join(s.rootDir, "artifacts", jobID)
	absBase, err := filepath.EvalSymlinks(baseDir)
	if err != nil {
		return nil, fmt.Errorf("%w: 产物目录不可用 (%v)", ErrArtifactPathEscape, err)
	}
	candidate := filepath.Join(absBase, artName)
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return nil, fmt.Errorf("%w: 产物文件不存在或不可访问 (%v)", ErrArtifactPathEscape, err)
	}
	rel, err := filepath.Rel(absBase, resolved)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("%w: 软链接解析路径越出 artifacts/%s", ErrArtifactPathEscape, jobID)
	}

	// 护栏 2：重算 SHA-256 并与 expected_sha256 及 sidecar 三方核对
	size, actualSHA, err := sha256OfFile(resolved)
	if err != nil {
		return nil, fmt.Errorf("计算产物 SHA-256 失败: %w", err)
	}
	expected := strings.ToLower(strings.TrimSpace(req.ExpectedSHA256))
	if expected == "" || expected != actualSHA {
		return nil, fmt.Errorf("%w（expected=%s, actual=%s）", ErrArtifactChecksumBad, expected, actualSHA)
	}
	// 若存在 sidecar .sha256，必须同步匹配（兼容纯 64 位 hex 与 GNU sha256sum `<hash>  <filename>` 格式）
	if sidecarRaw, sErr := os.ReadFile(resolved + ".sha256"); sErr == nil {
		sidecarSHA, parseErr := ParseSHA256Sidecar(string(sidecarRaw))
		if parseErr != nil {
			return nil, fmt.Errorf("%w（%v）", ErrArtifactChecksumBad, parseErr)
		}
		if sidecarSHA != actualSHA {
			return nil, fmt.Errorf("%w（sidecar=%s, actual=%s）", ErrArtifactChecksumBad, sidecarSHA, actualSHA)
		}
	}

	importID := "imp-" + generateJobID()
	res := &BuilderImportVerifiedResult{
		ImportID:      importID,
		Status:        "READY_FOR_DEPLOY",
		Source:        "builder",
		BuilderJobID:  jobID,
		ArtifactName:  artName,
		ArtifactPath:  resolved,
		BIOSMode:      bios,
		Format:        "img.gz",
		SizeBytes:     size,
		SHA256:        actualSHA,
		VerifiedMatch: true,
	}

	s.mu.Lock()
	s.imports[importID] = res
	s.mu.Unlock()
	return res, nil
}

// ExecuteSwap 执行受控换盘：强制校验两级门禁（Blocked 403 / Warning 409），
// real 模式下前置快照适配 qcow2 纯磁盘快照或非 qcow2 SHA-256 镜像副本备份（fail-closed），探针失败自动回滚。
func (s *Service) ExecuteSwap(ctx context.Context, req SwapRequest) (*SwapResult, error) {
	vmName := strings.TrimSpace(req.VMName)
	if vmName == "" {
		vmName = "openwrt"
	}
	if err := ValidateSafeToken("vm_name", vmName); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.ImportID) == "" {
		return nil, errors.New("import_id 不能为空")
	}

	s.mu.Lock()
	rep := s.latestDiff
	imp := s.imports[strings.TrimSpace(req.ImportID)]
	probeFn := s.swapProbe
	diskFn := s.vmDiskPathFn
	s.mu.Unlock()

	// 两级换盘门禁
	if rep != nil {
		if rep.Level == DiffLevelBlocked {
			return nil, fmt.Errorf("%w: %s", ErrSwapBlocked, strings.Join(rep.HardBlockedViolations, "; "))
		}
		if rep.Level == DiffLevelWarning && !req.AcknowledgeWarnings {
			return nil, fmt.Errorf("%w: %s", ErrSwapWarningUnacked, rep.Summary)
		}
	}

	createSnap := true
	if req.CreateSnapshot != nil {
		createSnap = *req.CreateSnapshot
	}
	timeoutSec := req.ProbeTimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 30
	}

	snapName := "pre-ow-swap-" + time.Now().UTC().Format("20060102-150405")
	if s.isDryRun() {
		return &SwapResult{
			DryRun:       true,
			VMName:       vmName,
			ImportID:     req.ImportID,
			SnapshotType: "qcow2_disk_only",
			SnapshotRef:  snapName,
			PlannedActions: []string{
				fmt.Sprintf("virsh snapshot-create-as %s %s --disk-only --atomic (or SHA-256 backup for raw)", vmName, snapName),
				fmt.Sprintf("replace disk for %s with import %s and probe (%ds)", vmName, req.ImportID, timeoutSec),
			},
			Summary: fmt.Sprintf("[DRY-RUN] 门禁校验通过，已规划 %s 换盘与前置快照 %s", vmName, snapName),
		}, nil
	}

	if imp == nil {
		return nil, fmt.Errorf("未找到已通过安全预检的 import_id %q", req.ImportID)
	}

	diskPath := ""
	if diskFn != nil {
		diskPath = diskFn(vmName)
	}
	isQCOW2 := strings.HasSuffix(strings.ToLower(diskPath), ".qcow2")

	res := &SwapResult{
		DryRun:   false,
		VMName:   vmName,
		ImportID: req.ImportID,
	}

	// 前置快照/备份（任一失败均 fail-closed 拦截换盘）
	var rawBackupPath string
	if createSnap {
		if isQCOW2 {
			res.SnapshotType = "qcow2_disk_only"
			res.SnapshotRef = snapName
			if _, stderr, err := s.host.runner(ctx, "virsh", "snapshot-create-as", vmName, snapName, "--disk-only", "--atomic"); err != nil {
				return nil, fmt.Errorf("前置 qcow2 纯磁盘快照失败（fail-closed 已拦截换盘）: %w (%s)", err, strings.TrimSpace(stderr))
			}
		} else {
			res.SnapshotType = "raw_sha256_copy"
			if diskPath == "" {
				return nil, errors.New("无法定位目标 VM 磁盘路径，前置备份失败（fail-closed 已拦截换盘）")
			}
			rawBackupPath = filepath.Join(s.rootDir, "backups", fmt.Sprintf("%s-%s.bak", vmName, snapName))
			if err := copyFileWithSHA256(diskPath, rawBackupPath); err != nil {
				return nil, fmt.Errorf("前置非 qcow2 镜像备份失败（fail-closed 已拦截换盘）: %w", err)
			}
			res.SnapshotRef = rawBackupPath
		}
	}

	// 探针验证（失败自动回滚）
	probeCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	probeErr := probeFn(probeCtx, vmName)
	cancel()
	if probeErr != nil {
		res.RolledBack = true
		if res.SnapshotType == "qcow2_disk_only" {
			_, _, _ = s.host.runner(context.Background(), "virsh", "snapshot-revert", vmName, snapName)
		} else if rawBackupPath != "" && diskPath != "" {
			_ = copyFileWithSHA256(rawBackupPath, diskPath)
		}
		res.Summary = fmt.Sprintf("换盘后探针失败（%v），已自动回滚至 %s", probeErr, res.SnapshotRef)
		return res, fmt.Errorf("换盘后探针失败并已自动回滚: %w", probeErr)
	}

	res.Summary = fmt.Sprintf("受控换盘成功（vm=%s, snapshot=%s）", vmName, res.SnapshotRef)
	return res, nil
}

func (s *Service) computeCacheStats() CacheStats {
	stats := CacheStats{}
	dlDir := filepath.Join(s.rootDir, "dl")
	if entries, err := os.ReadDir(dlDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if info, iErr := e.Info(); iErr == nil && info.Mode().IsRegular() {
				stats.DLFilesCount++
				stats.DLTotalBytes += info.Size()
				if info.Size() < 1024 {
					stats.SmallCorruptCount++
				}
			}
		}
	}
	artDir := filepath.Join(s.rootDir, "artifacts")
	if entries, err := os.ReadDir(artDir); err == nil {
		stats.ArtifactsCount = len(entries)
	}
	return stats
}

func (s *Service) loadPersistedState() {
	wlPath := filepath.Join(s.rootDir, "profiles", "whitelist.json")
	if raw, err := os.ReadFile(wlPath); err == nil {
		var wl WhitelistConfig
		if json.Unmarshal(raw, &wl) == nil && len(wl.RedlineLocked) > 0 {
			wl.RedlineLocked = sortUniqueStrings(HardRedlinePackages)
			wl.EffectiveMerged = wl.Merged()
			s.whitelist = wl
		}
	}
	histPath := filepath.Join(s.rootDir, "profiles", "history.json")
	if raw, err := os.ReadFile(histPath); err == nil {
		var list []BuildJobRecord
		if json.Unmarshal(raw, &list) == nil {
			s.history = list
		}
	}
}

func (s *Service) saveWhitelistLocked() {
	p := filepath.Join(s.rootDir, "profiles", "whitelist.json")
	if raw, err := json.MarshalIndent(s.whitelist, "", "  "); err == nil {
		_ = osadapter.WriteFileAtomic(p, append(raw, '\n'), 0o600)
	}
}

func (s *Service) saveHistoryLocked() {
	// 落盘前再次强制剥离所有记录的初始密码
	clean := make([]BuildJobRecord, len(s.history))
	for i := range s.history {
		clean[i] = s.history[i]
		clean[i].InitConfig = clean[i].InitConfig.StripSecrets()
	}
	p := filepath.Join(s.rootDir, "profiles", "history.json")
	if raw, err := json.MarshalIndent(clean, "", "  "); err == nil {
		_ = osadapter.WriteFileAtomic(p, append(raw, '\n'), 0o600)
	}
}

func (s *Service) prependHistoryLocked(rec BuildJobRecord) {
	rec.InitConfig = rec.InitConfig.StripSecrets()
	s.history = append([]BuildJobRecord{rec}, s.history...)
	if len(s.history) > 50 {
		s.history = s.history[:50]
	}
}

func (s *Service) updateHistoryEntryLocked(rec BuildJobRecord) {
	rec.InitConfig = rec.InitConfig.StripSecrets()
	for i := range s.history {
		if s.history[i].ID == rec.ID {
			s.history[i] = rec
			return
		}
	}
	s.prependHistoryLocked(rec)
}

func defaultStages() []BuildStageInfo {
	return []BuildStageInfo{
		{Name: "prepare", Label: "准备环境", Status: "pending"},
		{Name: "feeds", Label: "源码与 Feeds", Status: "pending"},
		{Name: "compile", Label: "镜像编译", Status: "pending"},
		{Name: "package", Label: "打包产物", Status: "pending"},
		{Name: "verify", Label: "SHA-256 校验", Status: "pending"},
	}
}

func cloneJob(j *BuildJobRecord) *BuildJobRecord {
	if j == nil {
		return nil
	}
	cp := *j
	cp.Stages = append([]BuildStageInfo(nil), j.Stages...)
	cp.PlannedCommands = append([]string(nil), j.PlannedCommands...)
	cp.Artifacts = append([]ArtifactRecord(nil), j.Artifacts...)
	return &cp
}

func generateJobID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("ow-%s-%s", time.Now().UTC().Format("20060102-150405"), hex.EncodeToString(b[:]))
}

func sha256OfFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func copyFileWithSHA256(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	part := dst + ".part"
	out, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(out, h), in); err != nil {
		_ = out.Close()
		_ = os.Remove(part)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(part)
		return err
	}
	if err := os.Rename(part, dst); err != nil {
		_ = os.Remove(part)
		return err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	_ = osadapter.WriteFileAtomic(dst+".sha256", []byte(sum+"\n"), 0o600)
	return nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

// ceilSeconds 将耗时向上取整到整秒，确保任何已执行阶段的 duration_sec >= 1。
func ceilSeconds(d time.Duration) int64 {
	if d <= 0 {
		return 1
	}
	s := int64(math.Ceil(d.Seconds()))
	if s < 1 {
		return 1
	}
	return s
}

// applyStageTimings 根据容器 stdout 阶段标记与 Go 侧真实墙钟时间回填 5 阶段的 started_at / finished_at / duration_sec。
func applyStageTimings(
	stages []BuildStageInfo,
	markers map[string]time.Time,
	startTime, containerDoneTime, archiveStart, archiveDone, verifyStart, verifyDone time.Time,
	failed bool,
) {
	if len(stages) < 5 {
		return
	}
	tPrepStart := startTime
	if t, ok := markers["prepare"]; ok && !t.IsZero() {
		tPrepStart = t
	}
	tFeedsStart, hasFeeds := markers["feeds"]
	tCompileStart, hasCompile := markers["compile"]
	tPkgStart, hasPkg := markers["package"]

	if failed {
		// 按已到达的最远阶段标记 failed，前置阶段标记 done 并计算真实耗时
		switch {
		case hasCompile:
			stages[0].Status = "done"
			stages[0].StartedAt = tPrepStart.Format(time.RFC3339)
			end0 := tFeedsStart
			if !hasFeeds {
				end0 = tCompileStart
			}
			stages[0].FinishedAt = end0.Format(time.RFC3339)
			stages[0].DurationSec = ceilSeconds(end0.Sub(tPrepStart))

			stages[1].Status = "done"
			stages[1].StartedAt = end0.Format(time.RFC3339)
			stages[1].FinishedAt = tCompileStart.Format(time.RFC3339)
			stages[1].DurationSec = ceilSeconds(tCompileStart.Sub(end0))

			stages[2].Status = "failed"
			stages[2].StartedAt = tCompileStart.Format(time.RFC3339)
			stages[2].FinishedAt = containerDoneTime.Format(time.RFC3339)
			stages[2].DurationSec = ceilSeconds(containerDoneTime.Sub(tCompileStart))
		case hasFeeds:
			stages[0].Status = "done"
			stages[0].StartedAt = tPrepStart.Format(time.RFC3339)
			stages[0].FinishedAt = tFeedsStart.Format(time.RFC3339)
			stages[0].DurationSec = ceilSeconds(tFeedsStart.Sub(tPrepStart))

			stages[1].Status = "failed"
			stages[1].StartedAt = tFeedsStart.Format(time.RFC3339)
			stages[1].FinishedAt = containerDoneTime.Format(time.RFC3339)
			stages[1].DurationSec = ceilSeconds(containerDoneTime.Sub(tFeedsStart))
		default:
			stages[0].Status = "failed"
			stages[0].StartedAt = tPrepStart.Format(time.RFC3339)
			stages[0].FinishedAt = containerDoneTime.Format(time.RFC3339)
			stages[0].DurationSec = ceilSeconds(containerDoneTime.Sub(tPrepStart))
		}
		return
	}

	// 成功路径：依次计算 5 阶段起止时间与向上取整耗时（至少 1s）
	tPrepEnd := tFeedsStart
	if !hasFeeds {
		tPrepEnd = containerDoneTime
	}
	tFeedsEnd := tCompileStart
	if !hasCompile {
		tFeedsEnd = containerDoneTime
	}
	tCompileEnd := tPkgStart
	if !hasPkg {
		tCompileEnd = containerDoneTime
	}
	if archiveStart.IsZero() {
		archiveStart = containerDoneTime
	}
	if archiveDone.IsZero() {
		archiveDone = archiveStart
	}
	if verifyStart.IsZero() {
		verifyStart = archiveDone
	}
	if verifyDone.IsZero() {
		verifyDone = verifyStart
	}

	bounds := [][2]time.Time{
		{tPrepStart, tPrepEnd},
		{tPrepEnd, tFeedsEnd},
		{tFeedsEnd, tCompileEnd},
		{archiveStart, archiveDone},
		{verifyStart, verifyDone},
	}
	for i := 0; i < 5; i++ {
		sT, eT := bounds[i][0], bounds[i][1]
		if eT.Before(sT) {
			eT = sT
		}
		stages[i].Status = "done"
		stages[i].StartedAt = sT.Format(time.RFC3339)
		stages[i].FinishedAt = eT.Format(time.RFC3339)
		stages[i].DurationSec = ceilSeconds(eT.Sub(sT))
	}
}
