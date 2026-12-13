module github.com/tuxbuddy/manage-agent

go 1.27.0

require (
	github.com/mattn/go-sqlite3 v1.14.54
	github.com/oekit/logx v0.15.1
	github.com/oekit/pkg v0.82.0
	github.com/tuxbuddy/manage-agent/plugins/protocol v0.0.0
	github.com/tuxbuddy/manage-agent/plugins/sdk v0.0.0
	google.golang.org/protobuf v1.36.12
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/kr/pretty v0.1.0 // indirect
	github.com/kr/text v0.2.0 // indirect
	gopkg.in/check.v1 v1.0.0-20180628173108-788fd7840127 // indirect
)

replace github.com/tuxbuddy/manage-agent/plugins/protocol => ./plugins/protocol

replace github.com/tuxbuddy/manage-agent/plugins/sdk => ./plugins/sdk
