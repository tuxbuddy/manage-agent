package main

import (
	"io"
	"os"
	"strings"
	"testing"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
)

// captureStdout 运行 fn 并返回其写到标准输出的内容。
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	saved := os.Stdout
	os.Stdout = writer
	done := make(chan string)
	go func() {
		var b strings.Builder
		_, _ = io.Copy(&b, reader)
		done <- b.String()
	}()
	fn()
	os.Stdout = saved
	_ = writer.Close()
	out := <-done
	_ = reader.Close()
	return out
}

func TestDumpValue(t *testing.T) {
	long := strings.Repeat("x", dumpValueLimit+10)
	str := func(s string) *string { return &s }
	num := 12.5
	cases := []struct {
		name   string
		metric *pb.Metric
		want   string
	}{
		{"string value", &pb.Metric{Name: "os_id", StrValue: str("ubuntu")}, "ubuntu"},
		{"numeric value", &pb.Metric{Name: "uptime", NumValue: &num}, "12.5"},
		{"nil value", &pb.Metric{Name: "x"}, ""},
		{"multi-line value is flattened and counted", &pb.Metric{StrValue: str("a\nb\nc")}, "[+2 lines] a\\nb\\nc"},
		{"long value is truncated by rune count", &pb.Metric{StrValue: str(long)}, strings.Repeat("x", dumpValueLimit) + "..."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := dumpValue(c.metric); got != c.want {
				t.Errorf("dumpValue = %q, want %q", got, c.want)
			}
		})
	}
}

func TestDumpGroups(t *testing.T) {
	str := func(s string) *string { return &s }
	packages := make([]*pb.Metric, 0, dumpSampleLimit+3)
	for i := 0; i < dumpSampleLimit+3; i++ {
		packages = append(packages, &pb.Metric{Name: "package", StrValue: str("p")})
	}
	out := captureStdout(t, func() {
		dumpGroups([]*pb.MetricGroup{
			{Name: "packages", Metrics: packages},
			{Name: "empty"},
		})
	})
	// 每个组输出一行条数；超过样例上限的组只打印前几条
	if got := strings.Count(out, "group="); got != 2 {
		t.Errorf("expected 2 group lines, got %d:\n%s", got, out)
	}
	if got := strings.Count(out, "package="); got != dumpSampleLimit {
		t.Errorf("expected %d sample lines for packages, got %d", dumpSampleLimit, got)
	}
	if !strings.Contains(out, "group=empty metrics=0") {
		t.Errorf("empty group should still be reported, got:\n%s", out)
	}
}
