module github.com/yi-nology/manage-agent/plugins/os-monitor

go 1.25.9

require (
	gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol v0.0.0-20260612085435-10fa3415a2cc
	github.com/robfig/cron/v3 v3.0.1
	github.com/yi-nology/manage-agent/plugins/sdk v0.0.0
	gopkg.in/yaml.v3 v3.0.1
)

require google.golang.org/protobuf v1.36.11 // indirect

replace github.com/yi-nology/manage-agent/plugins/sdk => ../sdk
