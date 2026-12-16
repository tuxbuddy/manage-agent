package relay_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
	"github.com/tuxbuddy/manage-agent/plugins/relay/relay"
)

func boolPtr(v bool) *bool { return &v }

type aclFixture struct {
	a          *runningNode
	b          *runningNode
	hits       *atomic.Int32
	restricted *atomic.Int32
}

func newACLFixture(t *testing.T, acl config.ACLConfig, sink func(relay.OpenAuditEvent)) *aclFixture {
	t.Helper()
	var hits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(backend.Close)
	addr := strings.TrimPrefix(backend.URL, "http://")
	addrA, addrB := freeAddr(t), freeAddr(t)
	limits := config.Limits{MaxStreams: 16, HopLimit: 8, OpenTimeoutMs: 1000}
	cfgA := config.Config{
		Enabled: true, NodeID: "/acl/a", Listen: addrA, Limits: limits, ACL: acl,
		Expose: []config.Expose{{Name: "unused", Addr: addr}},
	}
	cfgB := config.Config{
		Enabled: true, NodeID: "/acl/a/b", Listen: addrB, Limits: limits,
		Links: []config.Link{{PeerID: "/acl/a", Addr: addrA, Dial: config.DialSelf}},
		Expose: []config.Expose{
			{Name: "http", Addr: addr},
			{Name: "restricted", Addr: addr, AllowFrom: []string{"/other"}},
		},
	}
	a := startNodeWithOptions(t, cfgA, relay.Options{AuditSink: sink})
	b := startNode(t, cfgB)
	waitFor(t, 5*time.Second, "ACL fixture tunnel", func() bool {
		return a.node.Stats().Children == 1 && b.node.Stats().HasParent
	})
	return &aclFixture{a: a, b: b, hits: &hits}
}

func startNodeWithOptions(t *testing.T, cfg config.Config, opts relay.Options) *runningNode {
	t.Helper()
	node, err := relay.NewWithOptions(cfg, testLogger(), opts)
	if err != nil {
		t.Fatalf("relay.NewWithOptions(%s): %v", cfg.NodeID, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := node.Run(ctx); err != nil {
			t.Errorf("node %s Run: %v", cfg.NodeID, err)
		}
	}()
	rn := &runningNode{node: node, cancel: cancel, done: done}
	t.Cleanup(func() { rn.stop() })
	return rn
}

func dialHTTP(t *testing.T, node *relay.Node, target, service string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := node.Dial(ctx, target, service)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "GET / HTTP/1.0\r\n\r\n")
	body, readErr := io.ReadAll(conn)
	if readErr != nil {
		return "", readErr
	}
	return string(body), nil
}

func TestACLDisabledIgnoresRules(t *testing.T) {
	fx := newACLFixture(t, config.ACLConfig{
		Enabled: false,
		Rules: []config.ACLRule{{
			SourcePrefix: "/", TargetPrefix: "/", Action: "deny", Enabled: boolPtr(true),
		}},
	}, nil)
	body, err := dialHTTP(t, fx.a.node, "/acl/a/b", "http")
	if err != nil || !strings.Contains(body, "ok") {
		t.Fatalf("ACL disabled dial = %q err=%v", body, err)
	}
}

func TestACLAllowDenyPrecedenceAndDefaultDeny(t *testing.T) {
	allowHTTP := config.ACLRule{
		SourcePrefix: "/acl/a", TargetPrefix: "/acl/a/b",
		Services: []string{"http"}, Action: "allow", Enabled: boolPtr(true),
	}

	t.Run("allow-match", func(t *testing.T) {
		fx := newACLFixture(t, config.ACLConfig{Enabled: true, Rules: []config.ACLRule{allowHTTP}}, nil)
		body, err := dialHTTP(t, fx.a.node, "/acl/a/b", "http")
		if err != nil || !strings.Contains(body, "ok") {
			t.Fatalf("allowed dial = %q err=%v", body, err)
		}
	})

	t.Run("default-deny-before-stream", func(t *testing.T) {
		fx := newACLFixture(t, config.ACLConfig{
			Enabled: true,
			Rules: []config.ACLRule{{
				SourcePrefix: "/acl/a", TargetPrefix: "/acl/a/b",
				Services: []string{"restricted"}, Action: "allow", Enabled: boolPtr(true),
			}},
		}, nil)
		_, err := dialHTTP(t, fx.a.node, "/acl/a/b", "http")
		if relay.CodeOf(err) != relay.ErrCodeDenied {
			t.Fatalf("default deny code = %q err=%v", relay.CodeOf(err), err)
		}
		if fx.hits.Load() != 0 || fx.b.node.Stats().StreamsTotal != 0 {
			t.Fatalf("default deny reached downstream: hits=%d streams=%d", fx.hits.Load(), fx.b.node.Stats().StreamsTotal)
		}
	})

	t.Run("deny-precedence", func(t *testing.T) {
		fx := newACLFixture(t, config.ACLConfig{
			Enabled: true,
			Rules: []config.ACLRule{
				{SourcePrefix: "/", TargetPrefix: "/", Action: "allow", Enabled: boolPtr(true)},
				{SourcePrefix: "/acl/a", TargetPrefix: "/acl/a/b", Services: []string{"http"}, Action: "deny", Enabled: boolPtr(true)},
			},
		}, nil)
		_, err := dialHTTP(t, fx.a.node, "/acl/a/b", "http")
		if relay.CodeOf(err) != relay.ErrCodeDenied {
			t.Fatalf("deny precedence code = %q err=%v", relay.CodeOf(err), err)
		}
		if fx.hits.Load() != 0 || fx.b.node.Stats().StreamsTotal != 0 {
			t.Fatalf("deny rule reached downstream: hits=%d streams=%d", fx.hits.Load(), fx.b.node.Stats().StreamsTotal)
		}
	})

	t.Run("endpoint-allow-from-intersection", func(t *testing.T) {
		fx := newACLFixture(t, config.ACLConfig{
			Enabled: true,
			Rules:   []config.ACLRule{{SourcePrefix: "/", TargetPrefix: "/", Action: "allow", Enabled: boolPtr(true)}},
		}, nil)
		if body, err := dialHTTP(t, fx.a.node, "/acl/a/b", "http"); err != nil || !strings.Contains(body, "ok") {
			t.Fatalf("allowed http = %q err=%v", body, err)
		}
		_, err := dialHTTP(t, fx.a.node, "/acl/a/b", "restricted")
		if relay.CodeOf(err) != relay.ErrCodeDenied {
			t.Fatalf("restricted endpoint must deny by allow_from, code=%q err=%v", relay.CodeOf(err), err)
		}
	})
}

func TestOpenAuditEvents(t *testing.T) {
	events := make(chan relay.OpenAuditEvent, 8)
	fx := newACLFixture(t, config.ACLConfig{
		Enabled: true,
		Rules: []config.ACLRule{
			{SourcePrefix: "/acl/a", TargetPrefix: "/acl/a/b", Services: []string{"http"}, Action: "allow", Enabled: boolPtr(true)},
		},
	}, func(ev relay.OpenAuditEvent) { events <- ev })

	body, err := dialHTTP(t, fx.a.node, "/acl/a/b", "http")
	if err != nil || !strings.Contains(body, "ok") {
		t.Fatalf("audited dial = %q err=%v", body, err)
	}
	ev := <-events
	if ev.Result != relay.OpenResultOK || ev.NodeID != "/acl/a" || ev.Origin != "/acl/a" ||
		ev.Target != "/acl/a/b" || ev.Service != "http" || ev.TraceID == "" ||
		ev.DurationMs < 0 || ev.Bytes <= 0 || ev.ObservedAt == "" {
		t.Fatalf("ok audit event = %+v", ev)
	}

	// 未命中规则（默认拒绝）事件应立即可见，bytes=0。
	if _, err := dialHTTP(t, fx.a.node, "/acl/a/b", "other"); relay.CodeOf(err) != relay.ErrCodeDenied {
		t.Fatalf("other service err=%v", err)
	}
	denied := <-events
	if denied.Result != relay.ErrCodeDenied || denied.Service != "other" || denied.Bytes != 0 || denied.TraceID == "" {
		t.Fatalf("denied audit event = %+v", denied)
	}
}
