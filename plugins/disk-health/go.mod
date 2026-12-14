module github.com/tuxbuddy/manage-agent/plugins/disk-health

go 1.27.0

require (
	github.com/tuxbuddy/manage-agent v0.0.0-00010101000000-000000000000
	github.com/tuxbuddy/manage-agent/plugins/protocol v0.0.0
	github.com/tuxbuddy/manage-agent/plugins/sdk v0.0.0
	google.golang.org/protobuf v1.36.12
)

replace (
	github.com/tuxbuddy/manage-agent => ../../
	github.com/tuxbuddy/manage-agent/plugins/protocol => ../protocol
	github.com/tuxbuddy/manage-agent/plugins/sdk => ../sdk
)
