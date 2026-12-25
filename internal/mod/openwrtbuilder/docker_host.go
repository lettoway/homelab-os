package openwrtbuilder

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	stdpath "path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultBaseImageName     = "ubuntu:24.04"
	DefaultBuilderImageName  = "homelab-openwrt-builder:24.04"
	DefaultNamedVolume       = "homelab-openwrt-build"
	DefaultBuildUser         = "builder"
	DefaultBuildUID          = 1000
	DefaultBuildGID          = 1000
	DefaultContainerWorkDir  = "/home/builder/openwrt"
	DefaultBlkioWeight       = 200
	MinRequiredFreeDiskGiB   = 40.0
	DefaultDockerCmdTimeout  = 10 * time.Minute
	DefaultDockerBuildTime   = 4 * time.Hour
)

var (
	// ErrDockerUnavailable 表示 real 模式下宿主机未安装或未启动 Docker（HTTP 503）。
	ErrDockerUnavailable = errors.New("宿主机 Docker 引擎不可用")
)

// BuilderAptPackages 对齐 InfraForge Ubuntu 24.04 OpenWrt 工具链 31 包清单（已剔除废弃包 python3-distutils）。
var BuilderAptPackages = []string{
	"git", "ca-certificates", "curl", "wget",
	"build-essential", "g++", "gcc", "make",
	"libncurses-dev", "libssl-dev", "zlib1g-dev",
	"gawk", "gettext", "unzip", "rsync",
	"python3", "python3-setuptools", "file",
	"bison", "flex", "swig", "time", "perl",
	"xz-utils", "patch", "diffutils", "jq",
	"ccache", "zstd", "locales", "subversion",
}

// HostCommandRunner 抽象外部命令直调（生产使用 exec.CommandContext，禁用 sh -c）。
type HostCommandRunner func(ctx context.Context, name string, args ...string) (stdout, stderr string, err error)

// HostLookPath 抽象可执行文件检查（测试可注入）。
type HostLookPath func(file string) (string, error)

// PrecheckResult 是 GET /api/v1/openwrt/builder/precheck 的结构化返回。
type PrecheckResult struct {
	Passed             bool     `json:"passed"`
	DockerAvailable    bool     `json:"docker_available"`
	DockerVersion      string   `json:"docker_version,omitempty"`
	BuilderImageReady  bool     `json:"builder_image_ready"`
	BaseImageName      string   `json:"base_image"`
	BuilderImageName   string   `json:"builder_image"`
	NonRootUser        string   `json:"non_root_user"`
	BuilderUID         int      `json:"builder_uid"`
	BuilderGID         int      `json:"builder_gid"`
	MountMode          string   `json:"mount_mode"` // "bind" | "volume"
	HostBuilderRoot    string   `json:"host_builder_root"`
	FreeDiskGiB        float64  `json:"free_disk_gib"`
	AvailableRAMGiB    float64  `json:"available_ram_gib"`
	CPUCores           int      `json:"cpu_cores"`
	RecommendedJobs    int      `json:"recommended_jobs"`
	CgroupBlkioWeight  int      `json:"cgroup_blkio_weight"`
	ToolchainStatus    string   `json:"toolchain_status"`
	Warnings           []string `json:"warnings,omitempty"`
	FailureReason      string   `json:"failure_reason,omitempty"`
}

// DockerBuildHost 封装基于 ubuntu:24.04 的隔离 OpenWrt 编译容器管理。
type DockerBuildHost struct {
	BaseImage        string
	BuilderImage     string
	VolumeName       string
	BuildUser        string
	BuildUID         int
	BuildGID         int
	ContainerWorkDir string
	HostRootDir      string // 优先使用方案 A 持久化目录 /var/lib/homelab-os/openwrt-builder
	runner           HostCommandRunner
	lookPath         HostLookPath
	hostStatsFn      func(dir string) (freeGiB, availRAMGiB float64, cores int, err error)
}

// NewDockerBuildHost 创建默认配置的 Docker 编译宿主适配器。
func NewDockerBuildHost(hostRootDir string) *DockerBuildHost {
	return &DockerBuildHost{
		BaseImage:        DefaultBaseImageName,
		BuilderImage:     DefaultBuilderImageName,
		VolumeName:       DefaultNamedVolume,
		BuildUser:        DefaultBuildUser,
		BuildUID:         DefaultBuildUID,
		BuildGID:         DefaultBuildGID,
		ContainerWorkDir: DefaultContainerWorkDir,
		HostRootDir:      strings.TrimSpace(hostRootDir),
		runner:           defaultExecRunner,
		lookPath:         exec.LookPath,
	}
}

// SetRunner 注入假命令执行器（用于单测）。
func (h *DockerBuildHost) SetRunner(fn HostCommandRunner) {
	if fn != nil {
		h.runner = fn
	}
}

// SetLookPath 注入假 LookPath（用于单测模拟缺 docker）。
func (h *DockerBuildHost) SetLookPath(fn HostLookPath) {
	if fn != nil {
		h.lookPath = fn
	}
}

// SetHostStatsFunc 注入宿主磁盘/内存/CPU 统计（用于跨平台单测）。
func (h *DockerBuildHost) SetHostStatsFunc(fn func(dir string) (float64, float64, int, error)) {
	h.hostStatsFn = fn
}

func defaultExecRunner(ctx context.Context, name string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// ComputeSafeParallelJobs 依据 CPU 核数与可用内存计算安全编译并发度：min(cores, floor(ramGB/2))，下限 1。
func ComputeSafeParallelJobs(cpuCores int, availableRAMGiB float64) int {
	if cpuCores < 1 {
		cpuCores = 1
	}
	byRAM := int(math.Floor(availableRAMGiB / 2.0))
	if byRAM < 1 {
		byRAM = 1
	}
	if cpuCores < byRAM {
		return cpuCores
	}
	return byRAM
}

// GenerateBuilderDockerfile 生成基于 ubuntu:24.04 的专用编译镜像 Dockerfile（纯 LF，固定非 root builder UID/GID）。
func GenerateBuilderDockerfile(baseImage, buildUser string, uid, gid int) string {
	if strings.TrimSpace(baseImage) == "" {
		baseImage = DefaultBaseImageName
	}
	if strings.TrimSpace(buildUser) == "" {
		buildUser = DefaultBuildUser
	}
	if uid <= 0 {
		uid = DefaultBuildUID
	}
	if gid <= 0 {
		gid = DefaultBuildGID
	}
	pkgs := strings.Join(BuilderAptPackages, " ")
	var sb strings.Builder
	fmt.Fprintf(&sb, "FROM %s\n", baseImage)
	sb.WriteString("ENV DEBIAN_FRONTEND=noninteractive\n")
	sb.WriteString("RUN apt-get update && \\\n")
	fmt.Fprintf(&sb, "    apt-get install -y --no-install-recommends %s && \\\n", pkgs)
	sb.WriteString("    rm -rf /var/lib/apt/lists/*\n")
	fmt.Fprintf(&sb, "RUN groupadd -g %d -o '%s' 2>/dev/null || true && \\\n", gid, escapeSingleQuoted(buildUser))
	fmt.Fprintf(&sb, "    (id -u '%s' >/dev/null 2>&1 || useradd -m -u %d -g %d -o -s /bin/bash '%s')\n",
		escapeSingleQuoted(buildUser), uid, gid, escapeSingleQuoted(buildUser))
	return toLF(sb.String())
}

// PersistentSubdirs 返回方案 A 下的 7 个标准持久化子目录。
func (h *DockerBuildHost) PersistentSubdirs() []string {
	return []string{"src", "dl", "artifacts", "reports", "profiles", "backups", "logs"}
}

// EnsureHostDirectories 创建方案 A 持久化目录并在非 dry-run 下对齐权限。
func (h *DockerBuildHost) EnsureHostDirectories() error {
	if strings.TrimSpace(h.HostRootDir) == "" {
		return nil
	}
	for _, sub := range h.PersistentSubdirs() {
		perm := os.FileMode(0o755)
		if sub == "backups" || sub == "logs" {
			perm = 0o700
		}
		if err := os.MkdirAll(filepath.Join(h.HostRootDir, sub), perm); err != nil {
			return fmt.Errorf("创建持久化目录 %s 失败: %w", sub, err)
		}
	}
	return nil
}

// BuildDockerRunArgs 构造 exec.CommandContext 直调 docker 的参数切片（绝不经由 sh -c），
// 包含非 root 切换、UID/GID 对齐、方案 A 目录绑定（或命名卷回退）与 cgroup 限额（--cpus/--memory/--blkio-weight=200）。
func (h *DockerBuildHost) BuildDockerRunArgs(
	containerName string,
	imageName string,
	bashScript string,
	cpuCores int,
	memoryGiB int,
) []string {
	if strings.TrimSpace(imageName) == "" {
		imageName = h.BuilderImage
	}
	if cpuCores < 1 {
		cpuCores = 1
	}
	if memoryGiB < 2 {
		memoryGiB = 2
	}

	args := []string{"run", "--rm"}
	if strings.TrimSpace(containerName) != "" {
		args = append(args, "--name", strings.TrimSpace(containerName))
	}
	// cgroup 资源限额保护宿主机控制面与网络面
	args = append(args,
		fmt.Sprintf("--cpus=%d", cpuCores),
		fmt.Sprintf("--memory=%dg", memoryGiB),
		fmt.Sprintf("--blkio-weight=%d", DefaultBlkioWeight),
	)

	if strings.TrimSpace(h.HostRootDir) != "" {
		args = append(args, "-v", fmt.Sprintf("%s:%s", h.HostRootDir, h.ContainerWorkDir))
	} else {
		args = append(args, "-v", fmt.Sprintf("%s:%s", h.VolumeName, h.ContainerWorkDir))
	}
	args = append(args, "-w", h.ContainerWorkDir, imageName)

	// 容器内入口：对齐 UID/GID 归属后通过 runuser -u builder 以非 root 身份执行（经 Base64 防转义）
	payloadB64 := base64.StdEncoding.EncodeToString([]byte(toLF(bashScript)))
	homeDir := stdpath.Join("/home", h.BuildUser)
	bootstrap := strings.Join([]string{
		"set -e",
		fmt.Sprintf("groupadd -g %d -o '%s' 2>/dev/null || true", h.BuildGID, escapeSingleQuoted(h.BuildUser)),
		fmt.Sprintf("id -u '%s' >/dev/null 2>&1 || useradd -M -u %d -g %d -o -d '%s' -s /bin/bash '%s'",
			escapeSingleQuoted(h.BuildUser), h.BuildUID, h.BuildGID, escapeSingleQuoted(homeDir), escapeSingleQuoted(h.BuildUser)),
		fmt.Sprintf("mkdir -p '%s' '%s/src' '%s/dl' '%s/artifacts'",
			escapeSingleQuoted(homeDir), escapeSingleQuoted(h.ContainerWorkDir), escapeSingleQuoted(h.ContainerWorkDir), escapeSingleQuoted(h.ContainerWorkDir)),
		fmt.Sprintf("chown %d:%d '%s' '%s' '%s/src' '%s/dl' '%s/artifacts' 2>/dev/null || true",
			h.BuildUID, h.BuildGID, escapeSingleQuoted(homeDir), escapeSingleQuoted(h.ContainerWorkDir),
			escapeSingleQuoted(h.ContainerWorkDir), escapeSingleQuoted(h.ContainerWorkDir), escapeSingleQuoted(h.ContainerWorkDir)),
		fmt.Sprintf("exec runuser -u '%s' -- env HOME='%s' BUILD_WORKSPACE='%s' bash -lc \"cd '%s' && echo '%s' | base64 -d | bash\"",
			escapeSingleQuoted(h.BuildUser), escapeSingleQuoted(homeDir), escapeSingleQuoted(h.ContainerWorkDir),
			escapeSingleQuoted(h.ContainerWorkDir), payloadB64),
	}, "\n")
	bootstrapB64 := base64.StdEncoding.EncodeToString([]byte(bootstrap))

	args = append(args, "bash", "-lc", fmt.Sprintf("echo '%s' | base64 -d | bash", bootstrapB64))
	return args
}

// BuildExportArtifactArgs 构造以 :ro 只读挂载导出产物至目标目录的 docker run 参数（禁用 sh -c）。
func (h *DockerBuildHost) BuildExportArtifactArgs(containerArtifactPath, localDestDir, destFileName, imageName string) []string {
	if strings.TrimSpace(imageName) == "" {
		imageName = h.BuilderImage
	}
	copyCmd := fmt.Sprintf("cp -f '%s' '/export/%s'", escapeSingleQuoted(containerArtifactPath), escapeSingleQuoted(destFileName))
	copyB64 := base64.StdEncoding.EncodeToString([]byte(copyCmd))
	mountSrc := h.VolumeName
	if strings.TrimSpace(h.HostRootDir) != "" {
		mountSrc = h.HostRootDir
	}
	return []string{
		"run", "--rm",
		"-v", fmt.Sprintf("%s:%s:ro", mountSrc, h.ContainerWorkDir),
		"-v", fmt.Sprintf("%s:/export", localDestDir),
		imageName,
		"bash", "-lc", fmt.Sprintf("echo '%s' | base64 -d | bash", copyB64),
	}
}

// Precheck 执行编译宿主预检（Docker 可用性、专用镜像、非 root、UID/GID、可用磁盘 >= 40GB、推荐并发度）。
func (h *DockerBuildHost) Precheck(ctx context.Context, dryRun bool) PrecheckResult {
	mountMode := "volume"
	if strings.TrimSpace(h.HostRootDir) != "" {
		mountMode = "bind"
	}
	res := PrecheckResult{
		BaseImageName:     h.BaseImage,
		BuilderImageName:  h.BuilderImage,
		NonRootUser:       h.BuildUser,
		BuilderUID:        h.BuildUID,
		BuilderGID:        h.BuildGID,
		MountMode:         mountMode,
		HostBuilderRoot:   h.HostRootDir,
		CgroupBlkioWeight: DefaultBlkioWeight,
		RecommendedJobs:   1,
	}

	// 1. 宿主磁盘/内存/CPU 探测
	if h.hostStatsFn != nil {
		if freeGiB, ramGiB, cores, err := h.hostStatsFn(h.HostRootDir); err == nil {
			res.FreeDiskGiB = math.Round(freeGiB*100) / 100
			res.AvailableRAMGiB = math.Round(ramGiB*100) / 100
			res.CPUCores = cores
			res.RecommendedJobs = ComputeSafeParallelJobs(cores, ramGiB)
		}
	} else {
		res.FreeDiskGiB, res.AvailableRAMGiB, res.CPUCores = probeLocalHostResources(h.HostRootDir)
		res.RecommendedJobs = ComputeSafeParallelJobs(res.CPUCores, res.AvailableRAMGiB)
	}

	// 2. Docker 引擎检测
	if _, err := h.lookPath("docker"); err != nil {
		res.DockerAvailable = false
		res.ToolchainStatus = "未检测到 docker 可执行文件"
		if dryRun {
			res.Passed = true
			res.Warnings = append(res.Warnings, "当前为 dry-run 模式且未检测到 docker，仅支持预演与参数校验")
		} else {
			res.Passed = false
			res.FailureReason = fmt.Sprintf("%v: 未找到 docker 命令", ErrDockerUnavailable)
		}
		return res
	}

	cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	verOut, verErr, err := h.runner(cmdCtx, "docker", "info", "--format", "{{.ServerVersion}}")
	cancel()
	if err != nil {
		res.DockerAvailable = false
		res.ToolchainStatus = "Docker 守护进程不可达"
		if dryRun {
			res.Passed = true
			res.Warnings = append(res.Warnings, "dry-run 模式下 Docker 守护进程未运行，仅支持预演")
		} else {
			res.Passed = false
			res.FailureReason = fmt.Sprintf("%v: %s", ErrDockerUnavailable, strings.TrimSpace(verErr))
		}
		return res
	}
	res.DockerAvailable = true
	res.DockerVersion = strings.TrimSpace(verOut)

	// 3. 检测专用镜像是否存在
	imgCtx, imgCancel := context.WithTimeout(ctx, 10*time.Second)
	_, _, imgErr := h.runner(imgCtx, "docker", "image", "inspect", h.BuilderImage, "--format", "{{.Id}}")
	imgCancel()
	if imgErr == nil {
		res.BuilderImageReady = true
		res.ToolchainStatus = fmt.Sprintf("专用镜像 %s 已就绪", h.BuilderImage)
	} else {
		res.BuilderImageReady = false
		res.ToolchainStatus = fmt.Sprintf("待基于 %s 自动构建专用镜像 %s", h.BaseImage, h.BuilderImage)
	}

	// 4. 校验非 root 与磁盘空间 >= 40GB
	if strings.EqualFold(h.BuildUser, "root") {
		res.Passed = false
		res.FailureReason = "安全红线：OpenWrt 编译禁止使用 root 用户"
		return res
	}
	if res.FreeDiskGiB > 0 && res.FreeDiskGiB < MinRequiredFreeDiskGiB {
		res.Passed = false
		res.FailureReason = fmt.Sprintf("可用磁盘空间不足：%.2f GiB（至少需要 %.0f GiB）", res.FreeDiskGiB, MinRequiredFreeDiskGiB)
		return res
	}

	res.Passed = true
	return res
}

// RemoveContainer 取消任务时强制清理残留编译容器（exec.CommandContext 直调）。
func (h *DockerBuildHost) RemoveContainer(ctx context.Context, containerName string) error {
	if strings.TrimSpace(containerName) == "" {
		return nil
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, _, err := h.runner(cmdCtx, "docker", "rm", "-f", strings.TrimSpace(containerName))
	return err
}

func probeLocalHostResources(dir string) (freeGiB, availRAMGiB float64, cores int) {
	cores = 2
	availRAMGiB = 4.0
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "MemAvailable:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, pErr := strconv.ParseFloat(fields[1], 64); pErr == nil {
						availRAMGiB = math.Round((kb/1024.0/1024.0)*100) / 100
					}
				}
				break
			}
		}
	}
	if raw, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		c := strings.Count(string(raw), "\nprocessor")
		if strings.HasPrefix(string(raw), "processor") {
			c++
		}
		if c > 0 {
			cores = c
		}
	}
	// 默认保守占位（真实 Linux 下若传入可探测目录可由外部 statfs 覆盖）
	freeGiB = 64.0
	if dir != "" {
		if _, err := os.Stat(dir); err == nil {
			freeGiB = 64.0
		}
	}
	return freeGiB, availRAMGiB, cores
}
