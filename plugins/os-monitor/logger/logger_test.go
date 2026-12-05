package logger

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
)

// captureStdout 捕获 fn 执行期间写入到 stdout 的内容。
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	done := make(chan struct{})
	var buf bytes.Buffer
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()

	fn()
	_ = w.Close()
	<-done
	return buf.String()
}

func TestInitLogger(t *testing.T) {
	if err := InitLogger("info"); err != nil {
		t.Fatalf("InitLogger returned error: %v", err)
	}
	if logger == nil || logger.level != "info" {
		t.Fatalf("logger not initialized correctly: %+v", logger)
	}
}

func TestInfo_OutputsAtInfoLevel(t *testing.T) {
	_ = InitLogger("info")
	out := captureStdout(t, func() {
		Info("hello %s", "world")
	})
	if !strings.Contains(out, "[INFO]") || !strings.Contains(out, "hello world") {
		t.Errorf("Info output unexpected: %q", out)
	}
}

func TestInfo_SuppressedAtWarnAndErrorLevel(t *testing.T) {
	for _, lvl := range []string{"warn", "error"} {
		_ = InitLogger(lvl)
		out := captureStdout(t, func() { Info("should be suppressed") })
		if strings.Contains(out, "should be suppressed") {
			t.Errorf("level=%s: Info should be suppressed, got %q", lvl, out)
		}
	}
}

func TestDebug_OnlyAtDebugLevel(t *testing.T) {
	_ = InitLogger("debug")
	out := captureStdout(t, func() { Debug("debug-msg") })
	if !strings.Contains(out, "[DEBUG]") || !strings.Contains(out, "debug-msg") {
		t.Errorf("Debug at debug level not printed: %q", out)
	}

	_ = InitLogger("info")
	out = captureStdout(t, func() { Debug("debug-msg") })
	if strings.Contains(out, "debug-msg") {
		t.Errorf("Debug should be suppressed at info level: %q", out)
	}
}

func TestWarnAndError_AlwaysOutput(t *testing.T) {
	_ = InitLogger("error")
	out := captureStdout(t, func() {
		Warn("w-msg")
		Error("e-msg %d", 42)
	})
	if !strings.Contains(out, "[WARN]") || !strings.Contains(out, "w-msg") {
		t.Errorf("Warn missing: %q", out)
	}
	if !strings.Contains(out, "[ERROR]") || !strings.Contains(out, "e-msg 42") {
		t.Errorf("Error missing: %q", out)
	}
}
