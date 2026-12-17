package net

import "testing"

func TestIsVirtualNetDevice(t *testing.T) {
	virtual := []string{"lo", "cali1234abcd", "veth1a2b3c", "tunl0", "flannel.1", "cni0", "docker0", "virbr0", "br-1234", "vxlan.calico", "kube-ipvs0", "nodelocaldns", "dummy0", "ifb0", "ip6tnl0", "sit0", "gre0", "erspan0"}
	for _, name := range virtual {
		if !isVirtualNetDevice(name) {
			t.Errorf("isVirtualNetDevice(%q) = false, want true", name)
		}
	}
	physical := []string{"eth0", "enp3s0", "ens18", "eno1", "bond4", "bond0", "team0", "em1", "ib0"}
	for _, name := range physical {
		if isVirtualNetDevice(name) {
			t.Errorf("isVirtualNetDevice(%q) = true, want false", name)
		}
	}
}
