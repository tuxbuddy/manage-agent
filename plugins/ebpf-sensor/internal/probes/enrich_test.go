package probes

import "testing"

// fixtureEnricher 是 #61 富化测试的假件：只解析显式登记的 pid。
type fixtureEnricher map[uint32]map[string]any

func (f fixtureEnricher) Labels(pid uint32) map[string]any { return f[pid] }

// containerFixture 返回 pid 4242 的容器标签（与 internal/cri 同一套键名）。
func containerFixture() fixtureEnricher {
	return fixtureEnricher{4242: {
		"container_id":   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"namespace":      "prod",
		"pod_name":       "web-7f9d",
		"pod_uid":        "11111111-2222-3333-4444-555555555555",
		"container_name": "app",
	}}
}

func TestMergeContainerLabels(t *testing.T) {
	// 1) 可解析 → 全部容器键合入。
	dst := map[string]any{"pid": uint32(4242)}
	MergeContainerLabels(dst, containerFixture(), 4242)
	for _, k := range []string{"container_id", "namespace", "pod_name", "pod_uid", "container_name"} {
		if _, ok := dst[k]; !ok {
			t.Errorf("可解析时应合入 %s: %v", k, dst)
		}
	}
	if dst["namespace"] != "prod" {
		t.Errorf("namespace = %v", dst["namespace"])
	}

	// 2) 未解析（pid 不在 fixture 里）→ 一个容器键都不合入，绝不猜。
	dst = map[string]any{"pid": uint32(7)}
	MergeContainerLabels(dst, containerFixture(), 7)
	if _, ok := dst["container_id"]; ok {
		t.Fatalf("未解析不得合入容器标签: %v", dst)
	}

	// 3) 富化器缺席（探针关闭 / 无 CRI socket）→ 不改 dst，不 panic。
	dst = map[string]any{"pid": uint32(4242)}
	MergeContainerLabels(dst, nil, 4242)
	if len(dst) != 1 {
		t.Fatalf("富化器缺席不得改动 dst: %v", dst)
	}

	// 4) 富化器返回 nil（禁用态 Resolver）→ 同样不合入。
	MergeContainerLabels(dst, fixtureEnricher{}, 4242)
	if len(dst) != 1 {
		t.Fatalf("禁用态富化器不得改动 dst: %v", dst)
	}

	// 5) nil dst 不 panic。
	MergeContainerLabels(nil, containerFixture(), 4242)
}
