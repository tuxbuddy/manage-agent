module github.com/tuxbuddy/manage-agent/plugins/sdk

go 1.27.0

require (
	github.com/tuxbuddy/manage-agent/plugins/protocol v0.0.0
	google.golang.org/protobuf v1.36.12
)

replace github.com/tuxbuddy/manage-agent/plugins/protocol => ../protocol
