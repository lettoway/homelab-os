# Homelab OS

面向 All-in-One（软路由 OpenWrt + NAS + Docker + 通用 VM）场景的声明式 Homelab OS 控制平面（`homelabd`）。

当前处于 **Phase 0（骨架、契约与安全护栏）**，所有测试与演练均在无特权、无宿主机破坏性操作的前提下运行，支持 Linux 与 Windows 开发机。

## 快速开始

### 构建与静态检查

```bash
go build ./...
go vet ./...
```

### 运行单元测试

```bash
# Linux / 启用 CGO 的环境
go test -v -race ./...

# Windows 无 CGO 环境
go test -v ./...
```

### 冒烟运行（Dry-Run 模式）

```bash
go run ./cmd/homelabd \
  --dry-run \
  --listen 127.0.0.1:18080 \
  --state-dir ./tmp-state \
  --seed-config ./configs/state.example.yaml
```

更多架构设计与状态机说明见 [docs/phase0-architecture.md](docs/phase0-architecture.md)。
