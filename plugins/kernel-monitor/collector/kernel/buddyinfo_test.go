package kernel

import (
	"testing"
)

// buddyinfoFixture 是真实形态的 /proc/buddyinfo 样本（两 node × 三 zone）。
const buddyinfoFixture = `Node 0, zone      DMA      1      0      1      0      2      1      1      0      1      1      3
Node 0, zone    DMA32    100    200    300    400    500    600    700    800    900    1000      0
Node 0, zone   Normal   1024   2048   3072   4096   5120   6144   7168   8192   9216   10240   11264
Node 1, zone   Normal    512   1024   1536   2048   2560   3072   3584   4096   4608   5120    5632
`

func TestParseBuddyinfo_TagsAndCounts(t *testing.T) {
	metrics := ParseBuddyinfo(buddyinfoFixture, 1)
	// 4 行 × 11 个 order = 44 个样本
	if len(metrics) != 44 {
		t.Fatalf("len(metrics) = %d, want 44", len(metrics))
	}

	// 抽一个具体组合断言：Node 0 / Normal / order 3 → 4096
	found := false
	for _, m := range metrics {
		if m.Tags["node"] == "0" && m.Tags["zone"] == "Normal" && m.Tags["order"] == "3" {
			found = true
			if m.Name != "kernel_monitor.buddyinfo.blocks" {
				t.Errorf("name = %q", m.Name)
			}
			if m.NumValue == nil || *m.NumValue != 4096 {
				t.Errorf("value = %v, want 4096", m.NumValue)
			}
		}
	}
	if !found {
		t.Errorf("missing node=0 zone=Normal order=3 sample")
	}

	// 标签枚举有界：node 2 个 × zone 3 个 × order 11 个
	nodes, zones, orders := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, m := range metrics {
		nodes[m.Tags["node"]] = true
		zones[m.Tags["zone"]] = true
		orders[m.Tags["order"]] = true
	}
	if len(nodes) != 2 || len(zones) != 3 || len(orders) != 11 {
		t.Errorf("bounded tag enums wrong: nodes=%d zones=%d orders=%d",
			len(nodes), len(zones), len(orders))
	}
}

func TestParseBuddyinfo_EmptyAndGarbage(t *testing.T) {
	if got := ParseBuddyinfo("\n\n", 1); len(got) != 0 {
		t.Errorf("empty input should yield no metrics, got %d", len(got))
	}
	if got := ParseBuddyinfo("not buddyinfo at all\n", 1); len(got) != 0 {
		t.Errorf("garbage input should yield no metrics, got %d", len(got))
	}
}
