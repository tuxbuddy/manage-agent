package relay_test

import (
	"context"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/relay/relay"
)

// TestChainStatsOpenResultsAndBytes 锁定运行态自观测数据源（manage-agent#102）：
// 四节点链转发后各节点 OPEN 结果分类、流计数与隧道字节计数与真实请求一致。
func TestChainStatsOpenResultsAndBytes(t *testing.T) {
	fx := newChain(t, false, nil, 0)
	fx.waitReady(t)

	status, body, err := httpGetBody(t, "http://"+fx.ingress+"/stats")
	if err != nil || status != 200 || body != "ok:/stats" {
		t.Fatalf("ingress http = status %d body %q err %v", status, body, err)
	}

	// 请求完成并关闭后：四节点都有 ok 结果、流计数（B/C/D 接收 OPEN）和双向字节。
	deadline := time.Now().Add(3 * time.Second)
	for {
		ok := true
		for _, rn := range []*runningNode{fx.a, fx.b, fx.c, fx.d} {
			s := rn.node.Stats()
			if s.OpenResults[relay.OpenResultOK] < 1 || s.BytesRx <= 0 || s.BytesTx <= 0 {
				ok = false
			}
		}
		ok = ok && fx.b.node.Stats().StreamsTotal >= 1 && fx.c.node.Stats().StreamsTotal >= 1 && fx.d.node.Stats().StreamsTotal >= 1
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("chain runtime stats timeout: A=%+v B=%+v C=%+v D=%+v", fx.a.node.Stats(), fx.b.node.Stats(), fx.c.node.Stats(), fx.d.node.Stats())
		}
		time.Sleep(20 * time.Millisecond)
	}

	a, d := fx.a.node.Stats(), fx.d.node.Stats()
	if a.HasParent || a.Children != 1 {
		t.Fatalf("node A topology stats = %+v, want root with 1 child", a)
	}
	if !d.HasParent || d.Children != 0 {
		t.Fatalf("node D topology stats = %+v, want leaf with parent", d)
	}
	if len(a.OpenResults) != len(relay.OpenResultCodes()) {
		t.Fatalf("OpenResults keys = %d, want bounded %d", len(a.OpenResults), len(relay.OpenResultCodes()))
	}

	// 被 allow_from 拒绝（restricted）：A 与 D 都记录 denied，B/C 透传同样归类。
	if conn, derr := fx.a.node.Dial(context.Background(), "/a/b/c/d", "restricted"); derr == nil {
		_ = conn.Close()
		t.Fatal("Dial restricted service unexpectedly succeeded")
	} else if code := relay.CodeOf(derr); code != relay.ErrCodeDenied {
		t.Fatalf("Dial restricted code = %q, want %q", code, relay.ErrCodeDenied)
	}
	waitFor(t, 2*time.Second, "denied recorded on A and D", func() bool {
		return fx.a.node.Stats().OpenResults[relay.ErrCodeDenied] >= 1 &&
			fx.d.node.Stats().OpenResults[relay.ErrCodeDenied] >= 1
	})

	// 无路由：入口节点记录 no_route。
	if _, nerr := fx.a.node.Dial(context.Background(), "/a/no-such-node", "http"); relay.CodeOf(nerr) != relay.ErrCodeNoRoute {
		t.Fatalf("Dial no-route code = %q, want %q", relay.CodeOf(nerr), relay.ErrCodeNoRoute)
	}
	if got := fx.a.node.Stats().OpenResults[relay.ErrCodeNoRoute]; got < 1 {
		t.Fatalf("no_route count = %d, want >= 1", got)
	}
}
