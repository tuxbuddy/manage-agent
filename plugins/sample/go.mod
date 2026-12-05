module sample

go 1.25.12

require (
	gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol v0.0.0-20260612085435-10fa3415a2cc
	github.com/yi-nology/manage-agent/plugins/sdk v0.0.0
)

require google.golang.org/protobuf v1.36.11 // indirect

replace github.com/yi-nology/manage-agent/plugins/sdk => ../sdk
