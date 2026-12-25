package compute

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"strings"
	"testing"

	"github.com/lettoway/homelab-os/internal/core/osadapter"
	"github.com/lettoway/homelab-os/internal/core/state"
)

func TestRenderOpenWrtXMLModesAndBoot(t *testing.T) {
	// 1. single_nic_side + SeaBIOS -> 仅 br-lan，无 OVMF loader
	xmlSingle, err := RenderOpenWrtXML(OpenWrtVMSpec{
		Name:      "openwrt",
		Mode:      state.ModeSingleNICSide,
		VCPUs:     2,
		MemoryMiB: 512,
		BootMode:  "bios",
	})
	if err != nil {
		t.Fatalf("single_nic_side XML 渲染失败: %v", err)
	}
	var parsedSingle libvirtDomain
	if err := xml.Unmarshal(xmlSingle, &parsedSingle); err != nil {
		t.Fatalf("single_nic_side 输出非合法 XML: %v", err)
	}
	if len(parsedSingle.Devices.Interfaces) != 1 || parsedSingle.Devices.Interfaces[0].Source.Bridge != "br-lan" {
		t.Fatalf("single_nic_side 预期仅挂载 br-lan: %+v", parsedSingle.Devices.Interfaces)
	}
	if parsedSingle.OS.Loader != nil || parsedSingle.OS.NVRAM != "" {
		t.Fatalf("bios 模式不应包含 OVMF loader 或 nvram")
	}
	if len(parsedSingle.Devices.Serials) != 1 || len(parsedSingle.Devices.Consoles) != 1 {
		t.Fatalf("预期默认注入 serial0 串口控制台: serials=%+v consoles=%+v", parsedSingle.Devices.Serials, parsedSingle.Devices.Consoles)
	}

	// 2. dual_nic_router + WAN PCIe 直通 + UEFI (OVMF) + qcow2 格式自动推导
	xmlDualPCI, err := RenderOpenWrtXML(OpenWrtVMSpec{
		Name:       "openwrt",
		Mode:       state.ModeDualNICRouter,
		VCPUs:      2,
		MemoryMiB:  1024,
		BootMode:   "uefi",
		DiskPath:   "/var/lib/homelab-os/vms/openwrt/openwrt.qcow2",
		WANPCIAddr: "0000:01:00.0",
	})
	if err != nil {
		t.Fatalf("dual_nic_router (PCIe) XML 渲染失败: %v", err)
	}
	var parsedDualPCI libvirtDomain
	if err := xml.Unmarshal(xmlDualPCI, &parsedDualPCI); err != nil {
		t.Fatalf("dual_nic_router 输出非合法 XML: %v", err)
	}
	if parsedDualPCI.OS.Loader == nil || !strings.Contains(parsedDualPCI.OS.Loader.Path, "OVMF") || parsedDualPCI.OS.NVRAM == "" {
		t.Fatalf("uefi 模式应同时包含 OVMF loader 与 nvram: %+v", parsedDualPCI.OS)
	}
	if parsedDualPCI.Devices.Disks[0].Driver.Type != "qcow2" {
		t.Fatalf("预期按后缀自动推导 disk driver type=qcow2，实际 %q", parsedDualPCI.Devices.Disks[0].Driver.Type)
	}
	if len(parsedDualPCI.Devices.Interfaces) != 1 || parsedDualPCI.Devices.Interfaces[0].Source.Bridge != "br-lan" {
		t.Fatalf("dual_nic_router PCIe 模式下应有 1 个 br-lan 接口")
	}
	if len(parsedDualPCI.Devices.Hostdevs) != 1 || parsedDualPCI.Devices.Hostdevs[0].Source.Address.Bus != "0x01" {
		t.Fatalf("dual_nic_router PCIe 模式下应包含 WAN hostdev: %+v", parsedDualPCI.Devices.Hostdevs)
	}

	// 3. dual_nic_router 无 PCIe 地址 -> WAN 降级挂载 br-wan
	xmlDualBridge, err := RenderOpenWrtXML(OpenWrtVMSpec{
		Name:      "openwrt",
		Mode:      state.ModeDualNICRouter,
		VCPUs:     1,
		MemoryMiB: 256,
		BootMode:  "bios",
	})
	if err != nil {
		t.Fatalf("dual_nic_router (br-wan 降级) XML 渲染失败: %v", err)
	}
	var parsedDualBridge libvirtDomain
	if err := xml.Unmarshal(xmlDualBridge, &parsedDualBridge); err != nil {
		t.Fatalf("dual_nic_router 降级输出非合法 XML: %v", err)
	}
	if len(parsedDualBridge.Devices.Interfaces) != 2 ||
		parsedDualBridge.Devices.Interfaces[0].Source.Bridge != "br-lan" ||
		parsedDualBridge.Devices.Interfaces[1].Source.Bridge != "br-wan" {
		t.Fatalf("dual_nic_router 降级模式预期挂载 br-lan 与 br-wan: %+v", parsedDualBridge.Devices.Interfaces)
	}

	// 4. 参数校验红线：vcpu < 1、mem < 256、非法 pci_addr
	if _, err := RenderOpenWrtXML(OpenWrtVMSpec{Mode: state.ModeSingleNICSide, VCPUs: 0, MemoryMiB: 512}); err == nil {
		t.Fatalf("vcpus=0 应被拦截")
	}
	if _, err := RenderOpenWrtXML(OpenWrtVMSpec{Mode: state.ModeSingleNICSide, VCPUs: 1, MemoryMiB: 128}); err == nil {
		t.Fatalf("memory_mib=128 应被拦截")
	}
	if _, err := RenderOpenWrtXML(OpenWrtVMSpec{Mode: state.ModeDualNICRouter, VCPUs: 1, MemoryMiB: 256, WANPCIAddr: "invalid-pci"}); err == nil {
		t.Fatalf("非法 pci_addr 应被拦截")
	}
}

func makeGzipBytes(t *testing.T, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(payload); err != nil {
		t.Fatalf("写入 gzip 失败: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("关闭 gzip 失败: %v", err)
	}
	return buf.Bytes()
}

func TestOpenWrtImportSecurityAndGzipLimit(t *testing.T) {
	mock := osadapter.NewMockAdapter()
	mgr := NewOpenWrtManager("/var/lib/homelab-os", mock)
	mgr.SetMaxFirmwareBytes(1024 * 1024) // 测试注入 1 MiB 上限

	// 1. 合法 .img.gz 导入并校验 firmware.sha256
	payload := bytes.Repeat([]byte("OPENWRT-IMG-DATA"), 1024) // 16 KiB
	gzData := makeGzipBytes(t, payload)
	_ = mock.WriteFileAtomic("/tmp/openwrt-23.05.img.gz", gzData, 0o644)

	res, err := mgr.ImportFirmware(context.Background(), "/tmp/openwrt-23.05.img.gz")
	if err != nil {
		t.Fatalf("合法 .img.gz 导入失败: %v", err)
	}
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])
	if res.SHA256 != wantHex || res.SizeBytes != int64(len(payload)) || res.Format != "raw" {
		t.Fatalf("导入结果校验异常: got=%+v wantSHA=%s", res, wantHex)
	}
	shaBytes, err := mock.ReadFile(res.ChecksumPath)
	if err != nil || strings.TrimSpace(string(shaBytes)) != wantHex {
		t.Fatalf("firmware.sha256 内容异常: %q err=%v", string(shaBytes), err)
	}

	// 1b. qcow2 与 vmdk 格式自动探测导入
	qcow2Payload := append([]byte{'Q', 'F', 'I', 0xfb}, bytes.Repeat([]byte{0x01}, 256)...)
	_ = mock.WriteFileAtomic("/tmp/openwrt.qcow2", qcow2Payload, 0o644)
	resQcow, err := mgr.ImportFirmware(context.Background(), "/tmp/openwrt.qcow2")
	if err != nil || resQcow.Format != "qcow2" || !strings.HasSuffix(resQcow.ImagePath, "openwrt.qcow2") {
		t.Fatalf("qcow2 导入探测异常: res=%+v err=%v", resQcow, err)
	}

	vmdkPayload := append([]byte{'K', 'D', 'M', 'V'}, bytes.Repeat([]byte{0x02}, 256)...)
	_ = mock.WriteFileAtomic("/tmp/openwrt.vmdk", vmdkPayload, 0o644)
	resVmdk, err := mgr.ImportFirmware(context.Background(), "/tmp/openwrt.vmdk")
	if err != nil || resVmdk.Format != "vmdk" || !strings.HasSuffix(resVmdk.ImagePath, "openwrt.vmdk") {
		t.Fatalf("vmdk 导入探测异常: res=%+v err=%v", resVmdk, err)
	}

	// 2. 路径穿越拦截
	if _, err := mgr.ImportFirmware(context.Background(), "../evil.img"); !errors.Is(err, ErrInvalidFirmwarePath) {
		t.Fatalf("路径穿越 ../evil.img 应返回 ErrInvalidFirmwarePath，实际: %v", err)
	}
	if _, err := mgr.ImportFirmware(context.Background(), "/tmp/openwrt.iso"); !errors.Is(err, ErrInvalidFirmwarePath) {
		t.Fatalf("非 .img/.img.gz 后缀应返回 ErrInvalidFirmwarePath，实际: %v", err)
	}

	// 3. 超限 gzip 炸弹拦截（2 MiB 全零压缩后极小，解压超过 1 MiB 限额）
	bombPayload := bytes.Repeat([]byte{0x00}, 2*1024*1024)
	bombGz := makeGzipBytes(t, bombPayload)
	_ = mock.WriteFileAtomic("/tmp/bomb.img.gz", bombGz, 0o644)

	if _, err := mgr.ImportFirmware(context.Background(), "/tmp/bomb.img.gz"); !errors.Is(err, ErrFirmwareSizeExceeded) {
		t.Fatalf("超限 gzip 应返回 ErrFirmwareSizeExceeded，实际: %v", err)
	}
}

func TestOpenWrtLifecycleCommandsWithMock(t *testing.T) {
	mock := osadapter.NewMockAdapter()
	mock.InjectCommandResult("virsh", osadapter.CommandResult{Stdout: "running\n"})
	mgr := NewOpenWrtManager("/var/lib/homelab-os", mock)

	st, err := mgr.Deploy(context.Background(), OpenWrtVMSpec{
		Mode:      state.ModeSingleNICSide,
		VCPUs:     2,
		MemoryMiB: 512,
	})
	if err != nil || st.State != "defined" {
		t.Fatalf("Deploy 失败: st=%+v err=%v", st, err)
	}
	if err := mgr.Start(context.Background()); err != nil {
		t.Fatalf("Start 失败: %v", err)
	}
	if err := mgr.Stop(context.Background(), false); err != nil {
		t.Fatalf("Stop(shutdown) 失败: %v", err)
	}
	if err := mgr.Stop(context.Background(), true); err != nil {
		t.Fatalf("Stop(destroy) 失败: %v", err)
	}
	cur, err := mgr.Status(context.Background())
	if err != nil || cur.State != "running" {
		t.Fatalf("Status 失败: cur=%+v err=%v", cur, err)
	}

	cmds := mock.RecordedCommands()
	if len(cmds) != 5 {
		t.Fatalf("预期记录 5 条 virsh 命令，实际 %d: %+v", len(cmds), cmds)
	}
}

func TestComposeOrchestrationAndSecurity(t *testing.T) {
	mock := osadapter.NewMockAdapter()
	mgr := NewComposeManager("/var/lib/homelab-os", mock)

	// 1. 非法项目名与非法 tail 拦截
	for _, bad := range []string{"../escape", "BadUpper", "-leading-dash", "a/b", ""} {
		if err := mgr.Deploy(context.Background(), bad, "services: {}", ""); !errors.Is(err, ErrInvalidProjectName) {
			t.Fatalf("非法项目名 %q 应返回 ErrInvalidProjectName，实际: %v", bad, err)
		}
	}
	if _, err := mgr.Logs(context.Background(), "media", 2001); !errors.Is(err, ErrInvalidTail) {
		t.Fatalf("tail=2001 应返回 ErrInvalidTail，实际: %v", err)
	}
	if _, err := mgr.Logs(context.Background(), "media", -5); !errors.Is(err, ErrInvalidTail) {
		t.Fatalf("tail=-5 应返回 ErrInvalidTail，实际: %v", err)
	}

	// 2. 合法项目部署、列出与命令记录
	composeYAML := "services:\n  web:\n    image: nginx:alpine\n"
	if err := mgr.Deploy(context.Background(), "media_stack", composeYAML, "TZ=Asia/Shanghai\n"); err != nil {
		t.Fatalf("Compose Deploy 失败: %v", err)
	}
	written, err := mock.ReadFile("/var/lib/homelab-os/compose/media_stack/compose.yaml")
	if err != nil || string(written) != composeYAML {
		t.Fatalf("compose.yaml 写入内容异常: %q err=%v", string(written), err)
	}
	projects, err := mgr.ListProjects(context.Background())
	if err != nil || len(projects) != 1 || projects[0] != "media_stack" {
		t.Fatalf("ListProjects 异常: %v err=%v", projects, err)
	}

	// 3. ps --format json 兼容 NDJSON 与 JSON 数组两种格式
	ndjson := "{\"Service\":\"web\",\"State\":\"running\",\"Status\":\"Up 2 hours\",\"Publishers\":[{\"URL\":\"0.0.0.0\",\"TargetPort\":80,\"PublishedPort\":8080,\"Protocol\":\"tcp\"}]}\n{\"Service\":\"db\",\"State\":\"running\",\"Status\":\"Up 2 hours\",\"Ports\":\"5432/tcp\"}\n"
	mock.InjectCommandResult("docker", osadapter.CommandResult{Stdout: ndjson})
	psRes, err := mgr.Status(context.Background(), "media_stack")
	if err != nil || len(psRes.Services) != 2 || psRes.Services[0].Ports[0] != "0.0.0.0:8080->80/tcp" {
		t.Fatalf("NDJSON 解析异常: %+v err=%v", psRes, err)
	}

	jsonArr := `[{"Name":"media_stack-web-1","Service":"web","State":"exited","Status":"Exited (0)"}]`
	mock.InjectCommandResult("docker", osadapter.CommandResult{Stdout: jsonArr})
	psArrRes, err := mgr.Status(context.Background(), "media_stack")
	if err != nil || len(psArrRes.Services) != 1 || psArrRes.Services[0].State != "exited" {
		t.Fatalf("JSON 数组解析异常: %+v err=%v", psArrRes, err)
	}

	// 4. Down 与 Logs 命令记录
	mock.InjectCommandResult("docker", osadapter.CommandResult{Stdout: "line1\nline2\n"})
	logsOut, err := mgr.Logs(context.Background(), "media_stack", 50)
	if err != nil || !strings.Contains(logsOut, "line1") {
		t.Fatalf("Logs 执行异常: %q err=%v", logsOut, err)
	}
	if err := mgr.Down(context.Background(), "media_stack"); err != nil {
		t.Fatalf("Down 执行异常: %v", err)
	}
}
