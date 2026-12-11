package httpreport

import (
	"os"
	"testing"
)

func TestSourceTagsAlwaysCarriesNode(t *testing.T) {
	tags := sourceTags()
	if tags[sourceTagNode] == "" {
		t.Fatalf("node tag missing: %+v", tags)
	}
}

func TestSourceTagsBootIDOnLinux(t *testing.T) {
	if _, err := os.Stat("/proc/sys/kernel/random/boot_id"); err != nil {
		t.Skip("no /proc/sys/kernel/random/boot_id on this platform")
	}
	tags := sourceTags()
	if tags[sourceTagBootID] == "" {
		t.Fatalf("boot_id tag missing: %+v", tags)
	}
}

func TestSourceTagsPrefersNodeNameEnv(t *testing.T) {
	t.Setenv("NODE_NAME", "k8s-test-node")
	tags := sourceTags()
	if tags[sourceTagNode] != "k8s-test-node" {
		t.Fatalf("node tag = %q, want k8s-test-node", tags[sourceTagNode])
	}
}
