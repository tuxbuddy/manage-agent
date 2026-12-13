module github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor

go 1.27.0

require (
	github.com/cilium/ebpf v0.22.0
	github.com/tuxbuddy/manage-agent v0.0.0-00010101000000-000000000000
	golang.org/x/sys v0.51.0
)

replace github.com/tuxbuddy/manage-agent => ../../
