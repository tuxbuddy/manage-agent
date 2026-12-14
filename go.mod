module github.com/tuxbuddy/manage-agent

go 1.27.0

require (
	github.com/mattn/go-sqlite3 v1.14.54
	github.com/oekit/logx v0.15.1
	github.com/oekit/metrics v0.4.4
	github.com/oekit/pkg v0.82.0
	github.com/prometheus/client_golang v1.25.0
	github.com/tuxbuddy/manage-agent/plugins/protocol v0.0.0
	github.com/tuxbuddy/manage-agent/plugins/sdk v0.0.0
	google.golang.org/grpc v1.71.0
	google.golang.org/protobuf v1.36.12
	gopkg.in/yaml.v3 v3.0.1
	k8s.io/cri-api v0.32.1
)

require (
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/gogo/protobuf v1.3.2 // indirect
	github.com/kylelemons/godebug v1.1.0 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/oekit/core v0.23.1 // indirect
	github.com/prometheus/client_model v0.6.3 // indirect
	github.com/prometheus/common v0.72.0 // indirect
	github.com/prometheus/procfs v0.22.0 // indirect
	golang.org/x/net v0.59.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/text v0.42.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20250115164207-1a7da9e5054f // indirect
)

replace github.com/tuxbuddy/manage-agent/plugins/protocol => ./plugins/protocol

replace github.com/tuxbuddy/manage-agent/plugins/sdk => ./plugins/sdk
