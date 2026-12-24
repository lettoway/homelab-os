package compute

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	stdpath "path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
)

const (
	DefaultLogTail = 100
	MinLogTail     = 1
	MaxLogTail     = 2000
)

var composeProjectRegex = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// ComposeManager 管理位于 <state-dir>/compose/<project>/ 的 Docker Compose 项目。
type ComposeManager struct {
	stateDir string
	adapter  osadapter.OSAdapter
}

// NewComposeManager 创建 ComposeManager 实例。
func NewComposeManager(stateDir string, adapter osadapter.OSAdapter) *ComposeManager {
	return &ComposeManager{
		stateDir: strings.ReplaceAll(strings.TrimRight(stateDir, "/\\"), "\\", "/"),
		adapter:  adapter,
	}
}

// ValidateProjectName 校验项目名是否符合 ^[a-z0-9][a-z0-9_-]{0,62}$ 安全规则。
func ValidateProjectName(name string) error {
	if !composeProjectRegex.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidProjectName, name)
	}
	return nil
}

func (m *ComposeManager) composeRootDir() string {
	return stdpath.Join(m.stateDir, "compose")
}

func (m *ComposeManager) projectDir(project string) string {
	return stdpath.Join(m.composeRootDir(), project)
}

func (m *ComposeManager) composeFilePath(project string) string {
	return stdpath.Join(m.projectDir(project), "compose.yaml")
}

func (m *ComposeManager) envFilePath(project string) string {
	return stdpath.Join(m.projectDir(project), ".env")
}

// ListProjects 列出 <state-dir>/compose/ 下所有合法项目名称。
func (m *ComposeManager) ListProjects(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	entries, err := m.adapter.ReadDir(m.composeRootDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || m.adapter.IsDryRun() {
			return []string{}, nil
		}
		return nil, fmt.Errorf("读取 compose 目录失败: %w", err)
	}

	projects := make([]string, 0, len(entries))
	for _, name := range entries {
		if composeProjectRegex.MatchString(name) {
			projects = append(projects, name)
		}
	}
	sort.Strings(projects)
	return projects, nil
}

// Deploy 原子写入 compose.yaml（及可选 .env），并执行 docker compose up -d。
func (m *ComposeManager) Deploy(ctx context.Context, project, composeYAML, envContent string) error {
	if err := ValidateProjectName(project); err != nil {
		return err
	}
	if strings.TrimSpace(composeYAML) == "" {
		return errors.New("compose.yaml 内容不能为空")
	}

	composePath := m.composeFilePath(project)
	if err := m.adapter.WriteFileAtomic(composePath, []byte(composeYAML), 0o644); err != nil {
		return fmt.Errorf("原子写入 %s 失败: %w", composePath, err)
	}
	if envContent != "" {
		envPath := m.envFilePath(project)
		if err := m.adapter.WriteFileAtomic(envPath, []byte(envContent), 0o600); err != nil {
			return fmt.Errorf("原子写入 %s 失败: %w", envPath, err)
		}
	}

	if _, stderr, err := m.adapter.RunCommand(ctx, "docker", "compose", "-f", composePath, "-p", project, "up", "-d"); err != nil {
		return fmt.Errorf("执行 docker compose up -d 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

// Up 启动已存在的 Compose 项目（供开机编排器按序拉起使用）。
func (m *ComposeManager) Up(ctx context.Context, project string) error {
	if err := ValidateProjectName(project); err != nil {
		return err
	}
	composePath := m.composeFilePath(project)
	if _, stderr, err := m.adapter.RunCommand(ctx, "docker", "compose", "-f", composePath, "-p", project, "up", "-d"); err != nil {
		return fmt.Errorf("执行 docker compose up -d 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

// Down 停止并移除指定 Compose 项目的容器与网络。
func (m *ComposeManager) Down(ctx context.Context, project string) error {
	if err := ValidateProjectName(project); err != nil {
		return err
	}
	composePath := m.composeFilePath(project)
	if _, stderr, err := m.adapter.RunCommand(ctx, "docker", "compose", "-f", composePath, "-p", project, "down"); err != nil {
		return fmt.Errorf("执行 docker compose down 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}
	return nil
}

type composePSRaw struct {
	Name       string             `json:"Name"`
	Service    string             `json:"Service"`
	State      string             `json:"State"`
	Status     string             `json:"Status"`
	Ports      string             `json:"Ports"`
	Publishers []composePublisher `json:"Publishers"`
}

type composePublisher struct {
	URL           string `json:"URL"`
	TargetPort    int    `json:"TargetPort"`
	PublishedPort int    `json:"PublishedPort"`
	Protocol      string `json:"Protocol"`
}

// Status 查询并解析 docker compose ps --format json 输出（兼容 NDJSON 与 JSON 数组）。
func (m *ComposeManager) Status(ctx context.Context, project string) (*ComposeProjectStatus, error) {
	if err := ValidateProjectName(project); err != nil {
		return nil, err
	}
	composePath := m.composeFilePath(project)
	stdout, stderr, err := m.adapter.RunCommand(ctx, "docker", "compose", "-f", composePath, "-p", project, "ps", "--format", "json")
	if err != nil {
		return nil, fmt.Errorf("执行 docker compose ps 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}

	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" || (m.adapter.IsDryRun() && strings.HasPrefix(trimmed, "[DRY-RUN]")) {
		return &ComposeProjectStatus{
			Project:     project,
			ComposePath: composePath,
			Services:    []ComposeServiceStatus{},
		}, nil
	}

	services, err := ParseComposePSJSON(trimmed)
	if err != nil {
		return nil, err
	}

	return &ComposeProjectStatus{
		Project:     project,
		ComposePath: composePath,
		Services:    services,
	}, nil
}

// ParseComposePSJSON 解析 docker compose ps --format json 输出，同时兼容 JSON 数组和 NDJSON。
func ParseComposePSJSON(raw string) ([]ComposeServiceStatus, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []ComposeServiceStatus{}, nil
	}

	var items []composePSRaw
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
			return nil, fmt.Errorf("解析 compose ps JSON 数组失败: %w", err)
		}
	} else {
		scanner := bufio.NewScanner(strings.NewReader(trimmed))
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var item composePSRaw
			if err := json.Unmarshal([]byte(line), &item); err != nil {
				return nil, fmt.Errorf("解析 compose ps NDJSON 行失败: %w", err)
			}
			items = append(items, item)
		}
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("扫描 compose ps 输出失败: %w", err)
		}
	}

	out := make([]ComposeServiceStatus, 0, len(items))
	for _, it := range items {
		name := it.Service
		if name == "" {
			name = it.Name
		}
		var ports []string
		if len(it.Publishers) > 0 {
			for _, p := range it.Publishers {
				proto := p.Protocol
				if proto == "" {
					proto = "tcp"
				}
				if p.PublishedPort > 0 {
					host := p.URL
					if host == "" {
						host = "0.0.0.0"
					}
					ports = append(ports, fmt.Sprintf("%s:%d->%d/%s", host, p.PublishedPort, p.TargetPort, proto))
				} else if p.TargetPort > 0 {
					ports = append(ports, fmt.Sprintf("%d/%s", p.TargetPort, proto))
				}
			}
		} else if strings.TrimSpace(it.Ports) != "" {
			for _, p := range strings.Split(it.Ports, ",") {
				if tp := strings.TrimSpace(p); tp != "" {
					ports = append(ports, tp)
				}
			}
		}

		out = append(out, ComposeServiceStatus{
			Name:   name,
			State:  it.State,
			Status: it.Status,
			Ports:  ports,
		})
	}
	return out, nil
}

// Logs 获取指定 Compose 项目最近 tail 行日志（tail 默认 100，合法范围 1..2000）。
func (m *ComposeManager) Logs(ctx context.Context, project string, tail int) (string, error) {
	if err := ValidateProjectName(project); err != nil {
		return "", err
	}
	if tail == 0 {
		tail = DefaultLogTail
	}
	if tail < MinLogTail || tail > MaxLogTail {
		return "", fmt.Errorf("%w: 当前值 %d", ErrInvalidTail, tail)
	}

	composePath := m.composeFilePath(project)
	stdout, stderr, err := m.adapter.RunCommand(ctx, "docker", "compose", "-f", composePath, "-p", project, "logs", "--tail", strconv.Itoa(tail))
	if err != nil {
		return "", fmt.Errorf("执行 docker compose logs 失败: %w (stderr: %s)", err, strings.TrimSpace(stderr))
	}
	return stdout, nil
}
