package relay_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
	"github.com/tuxbuddy/manage-agent/plugins/relay/relay"
)

type tapBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *tapBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *tapBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func tapReadFrame(r io.Reader, out any) error {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(head[:])
	if size == 0 || size > 64<<10 {
		return fmt.Errorf("bad frame size %d", size)
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return err
	}
	return json.Unmarshal(payload, out)
}

func tapWriteFrame(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(payload)))
	if _, err := w.Write(head[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

func tapYamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.AcceptBacklog = 256
	return cfg
}

// TestE2EMiddleNodeSeesOnlyTLS 在 A 与 D 之间放一个自定义中间节点 B：
// B 完成线协议握手、OPEN 转发后对每条 stream 的双向字节做抓取。
// 断言 B 侧只能看到内层 TLS 记录，找不到 HTTP 明文关键字。
func TestE2EMiddleNodeSeesOnlyTLS(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "ok:%s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)
	httpAddr := strings.TrimPrefix(backend.URL, "http://")

	innerPKI := newTestPKI(t)
	aCert, aKey := innerPKI.issue(t, "e2e-a")
	dCert, dKey := innerPKI.issue(t, "e2e-d")

	// A 监听供中间 B 拨入；B 监听供 D 拨入（B 是测试自定义节点，不加载内层证书）。
	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen B: %v", err)
	}
	t.Cleanup(func() { _ = lnB.Close() })
	addrB := lnB.Addr().String()
	addrA := freeAddr(t)
	ingress := freeAddr(t)
	limits := config.Limits{MaxStreams: 64, HopLimit: 16, OpenTimeoutMs: 2000}

	cfgA := config.Config{
		Enabled: true, NodeID: "/a", Listen: addrA, Limits: limits,
		Ingress: []config.Ingress{{Listen: ingress, Target: "/a/b/c/d", Service: "http", E2E: true}},
		E2E: config.E2EConfig{Enabled: true, TLS: config.E2ETLSConfig{
			CAFile: innerPKI.caFile, CertFile: aCert, KeyFile: aKey, ServerName: "localhost",
		}},
	}
	cfgD := config.Config{
		Enabled: true, NodeID: "/a/b/c/d", Limits: limits,
		Links:  []config.Link{{PeerID: "/a/b", Addr: addrB, Dial: config.DialSelf}},
		Expose: []config.Expose{{Name: "http", Addr: httpAddr, E2E: true}},
		E2E: config.E2EConfig{Enabled: true, TLS: config.E2ETLSConfig{
			CAFile: innerPKI.caFile, CertFile: dCert, KeyFile: dKey, ServerName: "localhost",
		}},
	}

	c2s := &tapBuffer{}
	s2c := &tapBuffer{}
	startNode(t, cfgA)
	startNode(t, cfgD)

	go func() {
		// 1) B 作为子节点拨入 A。
		var upConn net.Conn
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			c, derr := net.DialTimeout("tcp", addrA, 200*time.Millisecond)
			if derr == nil {
				upConn = c
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if upConn == nil {
			return
		}
		if err := tapWriteFrame(upConn, relay.Hello{V: relay.ProtocolVersion, NodeID: "/a/b", Role: "relay"}); err != nil {
			_ = upConn.Close()
			return
		}
		var ack relay.HelloAck
		if err := tapReadFrame(upConn, &ack); err != nil || !ack.OK || ack.NodeID != "/a" {
			_ = upConn.Close()
			return
		}
		upSess, err := yamux.Client(upConn, tapYamuxConfig())
		if err != nil {
			_ = upConn.Close()
			return
		}
		// 2) 接受 D 的入站连接（D 为子节点，B 作为其父节点）。
		dConn, err := lnB.Accept()
		if err != nil {
			return
		}
		var dHello relay.Hello
		if err := tapReadFrame(dConn, &dHello); err != nil || strings.TrimSpace(dHello.NodeID) != "/a/b/c/d" {
			_ = dConn.Close()
			return
		}
		if err := tapWriteFrame(dConn, relay.HelloAck{V: relay.ProtocolVersion, OK: true, NodeID: "/a/b"}); err != nil {
			_ = dConn.Close()
			return
		}
		downSess, err := yamux.Server(dConn, tapYamuxConfig())
		if err != nil {
			_ = dConn.Close()
			return
		}
		// 3) 转发 A→D 的 OPEN 与业务字节，并在 B 侧抓取 OPEN OK 后的全部流量。
		for {
			upStream, err := upSess.AcceptStream()
			if err != nil {
				return
			}
			go func(us *yamux.Stream) {
				defer us.Close()
				var req relay.OpenRequest
				if err := tapReadFrame(us, &req); err != nil {
					return
				}
				ds, err := downSess.OpenStream()
				if err != nil {
					_ = tapWriteFrame(us, relay.OpenResponse{V: relay.ProtocolVersion, OK: false, Error: relay.ErrCodeUnreachable, Message: err.Error()})
					return
				}
				defer ds.Close()
				if err := tapWriteFrame(ds, req); err != nil {
					return
				}
				var resp relay.OpenResponse
				if err := tapReadFrame(ds, &resp); err != nil {
					return
				}
				if err := tapWriteFrame(us, resp); err != nil || !resp.OK {
					return
				}
				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(ds, io.TeeReader(us, c2s))
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(us, io.TeeReader(ds, s2c))
					done <- struct{}{}
				}()
				<-done
				_ = us.Close()
				_ = ds.Close()
				<-done
			}(upStream)
		}
	}()

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	var status int
	var body string
	waitFor(t, 5*time.Second, "e2e request through tap middle", func() bool {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+ingress+"/secret", nil)
		req.Header.Set("Connection", "close")
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		status, body = resp.StatusCode, string(raw)
		return status == 200 && body == "ok:/secret"
	})
	_ = status
	waitFor(t, 3*time.Second, "tap buffers populated", func() bool {
		return len(c2s.Bytes()) > 0 && len(s2c.Bytes()) > 0
	})
	upBytes := c2s.Bytes()
	downBytes := s2c.Bytes()
	// 内层 TLS 1.3 握手记录首字节为 0x16（Handshake），业务为密文记录。
	if upBytes[0] != 0x16 || downBytes[0] != 0x16 {
		t.Fatalf("tap stream is not TLS record: c2s[0]=0x%02x s2c[0]=0x%02x", upBytes[0], downBytes[0])
	}
	for _, needle := range []string{"GET /secret", "HTTP/1.1", "Host:", "ok:/secret"} {
		if bytes.Contains(upBytes, []byte(needle)) {
			t.Fatalf("middle node saw plaintext %q in client→server bytes", needle)
		}
		if bytes.Contains(downBytes, []byte(needle)) {
			t.Fatalf("middle node saw plaintext %q in server→client bytes", needle)
		}
	}
}
