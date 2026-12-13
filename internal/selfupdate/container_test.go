package selfupdate

import (
	"os"
	"testing"
)

// fakeFS 是可控文件系统的测试替身。
type fakeFS struct {
	files map[string][]byte
	env   map[string]string
}

func (f fakeFS) Exists(path string) bool {
	_, ok := f.files[path]
	return ok
}

func (f fakeFS) ReadFile(path string) ([]byte, error) {
	b, ok := f.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}

func (f fakeFS) Getenv(key string) string { return f.env[key] }

func TestDetectContainer(t *testing.T) {
	cases := []struct {
		name   string
		fs     fakeFS
		reason string
	}{
		{"dockerenv", fakeFS{files: map[string][]byte{"/.dockerenv": nil}}, "/.dockerenv exists"},
		{"podman", fakeFS{files: map[string][]byte{"/run/.containerenv": nil}}, "/run/.containerenv exists"},
		{"cgroup docker", fakeFS{files: map[string][]byte{"/proc/1/cgroup": []byte("12:docker:/abc")}}, "/proc/1/cgroup mentions docker"},
		{"cgroup kubepods", fakeFS{files: map[string][]byte{"/proc/1/cgroup": []byte("0::/kubepods.slice")}}, "/proc/1/cgroup mentions kubepods"},
		{"k8s env", fakeFS{env: map[string]string{"KUBERNETES_SERVICE_HOST": "10.0.0.1"}}, "KUBERNETES_SERVICE_HOST is set"},
		{"bare metal", fakeFS{files: map[string][]byte{"/proc/1/cgroup": []byte("0::/init.scope")}}, ""},
	}
	for _, c := range cases {
		got := DetectContainerReason(c.fs)
		if got != c.reason {
			t.Fatalf("%s: reason = %q, want %q", c.name, got, c.reason)
		}
		if DetectContainer(c.fs) != (c.reason != "") {
			t.Fatalf("%s: DetectContainer disagrees with reason", c.name)
		}
	}
}
