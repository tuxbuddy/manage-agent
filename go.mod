module github.com/tuxbuddy/manage-agent

go 1.27.0

require (
	github.com/mattn/go-sqlite3 v1.14.55
	github.com/oekit/concurrency v0.51.0
	github.com/oekit/logx v0.15.1
	github.com/oekit/metrics v0.4.4
	github.com/oekit/pkg v0.85.0
	github.com/prometheus/client_golang v1.25.0
	github.com/tuxbuddy/manage-agent/plugins/protocol v0.0.0
	github.com/tuxbuddy/manage-agent/plugins/sdk v0.0.0
	google.golang.org/grpc v1.86.0
	google.golang.org/protobuf v1.36.12
	gopkg.in/yaml.v3 v3.0.1
	k8s.io/cri-api v0.38.0
)

require (
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/kylelemons/godebug v1.1.0 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/oekit/core v0.23.1 // indirect
	github.com/pandatix/go-abnf v0.5.5 // indirect
	github.com/prometheus/client_model v0.6.3 // indirect
	github.com/prometheus/common v0.74.0 // indirect
	github.com/prometheus/procfs v0.23.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.14.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261214173527-5f09e1c32006 // indirect
)

replace github.com/tuxbuddy/manage-agent/plugins/protocol => ./plugins/protocol

replace github.com/tuxbuddy/manage-agent/plugins/sdk => ./plugins/sdk
