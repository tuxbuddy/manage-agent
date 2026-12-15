module github.com/tuxbuddy/manage-agent/plugins/os-monitor

go 1.27.0

require (
	github.com/robfig/cron/v3 v3.0.1
	github.com/tuxbuddy/manage-agent v0.0.0-00010101000000-000000000000
	github.com/tuxbuddy/manage-agent/plugins/protocol v0.0.0
	github.com/tuxbuddy/manage-agent/plugins/sdk v0.0.0
	golang.org/x/sys v0.51.0
	google.golang.org/protobuf v1.36.12
	gopkg.in/yaml.v3 v3.0.1
)

replace (
	github.com/tuxbuddy/manage-agent => ../../
	github.com/tuxbuddy/manage-agent/plugins/protocol => ../protocol
	github.com/tuxbuddy/manage-agent/plugins/sdk => ../sdk
)
