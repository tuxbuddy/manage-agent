module github.com/tuxbuddy/manage-agent/plugins/exporter-bridge

go 1.27.0

require (
	github.com/prometheus/client_model v0.6.3
	github.com/prometheus/common v0.74.0
	github.com/tuxbuddy/manage-agent/plugins/protocol v0.0.0
	github.com/tuxbuddy/manage-agent/plugins/sdk v0.0.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/pandatix/go-abnf v0.5.5 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace (
	github.com/tuxbuddy/manage-agent/plugins/protocol => ../protocol
	github.com/tuxbuddy/manage-agent/plugins/sdk => ../sdk
)
