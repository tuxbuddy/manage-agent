module github.com/tuxbuddy/manage-agent/plugins/ebpf-sensor

go 1.27.0

require (
	github.com/gogo/protobuf v1.3.2 // indirect
	github.com/oekit/logx v0.15.1 // indirect
	github.com/oekit/pkg v0.82.0 // indirect
	github.com/tuxbuddy/manage-agent/plugins/protocol v0.0.0 // indirect
	golang.org/x/net v0.48.0 // indirect
	golang.org/x/text v0.32.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20250115164207-1a7da9e5054f // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace github.com/tuxbuddy/manage-agent => ../../

require (
	github.com/cilium/ebpf v0.22.0
	github.com/tuxbuddy/manage-agent v0.0.0-00010101000000-000000000000
	github.com/tuxbuddy/manage-agent/plugins/sdk v0.0.0
	golang.org/x/sys v0.51.0
	google.golang.org/grpc v1.71.0
	gopkg.in/yaml.v3 v3.0.1
	k8s.io/cri-api v0.32.1
)

replace github.com/tuxbuddy/manage-agent/plugins/sdk => ../../plugins/sdk

replace github.com/tuxbuddy/manage-agent/plugins/protocol => ../../plugins/protocol
