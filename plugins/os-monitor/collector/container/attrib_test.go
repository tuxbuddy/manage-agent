package container

import "testing"

// 64 位容器 ID 样本（形态合法的全 hex）。
const (
	idA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	idB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	idC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	idD = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	// pod UID：标准 UUID 形态与 systemd 下划线形态。
	uidHyphen = "632ae3d4-d7f5-4fb0-8a4f-ded92e4b3a71"
	uidUnder  = "632ae3d4_d7f5_4fb0_8a4f_ded92e4b3a71"
)

// TestParseAttribution_SystemdScope：v2 systemd 驱动形态——scope 名带
// 运行时前缀，pod slice UID 下划线归一化回连字符，QoS 从 slice 段取。
func TestParseAttribution_SystemdScope(t *testing.T) {
	rel := "kubepods.slice/kubepods-burstable-pod" + uidUnder +
		".slice/cri-containerd-" + idA + ".scope"
	a, ok := ParseAttribution(rel)
	if !ok {
		t.Fatal("systemd scope 路径应可归属")
	}
	if a.ContainerID != idA {
		t.Errorf("ContainerID = %q", a.ContainerID)
	}
	if a.PodUID != uidHyphen {
		t.Errorf("PodUID = %q, want 归一化为连字符形态 %q", a.PodUID, uidHyphen)
	}
	if a.QoS != "burstable" {
		t.Errorf("QoS = %q, want burstable", a.QoS)
	}
	if a.Runtime != "containerd" {
		t.Errorf("Runtime = %q, want containerd", a.Runtime)
	}
}

// TestParseAttribution_CgroupfsV1：v1 cgroupfs 驱动形态（末段即容器 ID，
// kubepods 段带 QoS；无运行时标记时 Runtime 保持缺席）。
func TestParseAttribution_CgroupfsV1(t *testing.T) {
	rel := "kubepods/besteffort/pod" + uidHyphen + "/" + idB
	a, ok := ParseAttribution(rel)
	if !ok {
		t.Fatal("v1 cgroupfs 路径应可归属")
	}
	if a.ContainerID != idB || a.PodUID != uidHyphen {
		t.Errorf("归属 = %+v", a)
	}
	if a.QoS != "besteffort" {
		t.Errorf("QoS = %q, want besteffort", a.QoS)
	}
	if a.Runtime != "" {
		t.Errorf("Runtime 应缺席（路径无运行时标记），got %q", a.Runtime)
	}
}

// TestParseAttribution_DockerAndGuaranteed：/docker/<id> 与 guaranteed QoS。
func TestParseAttribution_DockerAndGuaranteed(t *testing.T) {
	a, ok := ParseAttribution("docker/" + idC)
	if !ok || a.Runtime != "docker" || a.ContainerID != idC {
		t.Fatalf("docker 归属 = %+v, ok=%v", a, ok)
	}
	a, ok = ParseAttribution("kubepods/guaranteed/pod" + uidUnder + "/" + idD)
	if !ok || a.QoS != "guaranteed" || a.PodUID != uidHyphen {
		t.Fatalf("guaranteed 归属 = %+v, ok=%v", a, ok)
	}
}

// TestParseAttribution_RejectsNonContainer：宿主 cgroup / 根路径 / 偶发
// 64-hex 都不得判成容器（绝不猜归属）。
func TestParseAttribution_RejectsNonContainer(t *testing.T) {
	for _, rel := range []string{
		"",
		"/",
		"system.slice/sshd.service",
		"user.slice/user-1000.slice/session-3.scope",
		// 64-hex 出现在非容器运行时目录树：不采信。
		"misc/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	} {
		if a, ok := ParseAttribution(rel); ok {
			t.Errorf("路径 %q 不应归属为容器: %+v", rel, a)
		}
	}
}
