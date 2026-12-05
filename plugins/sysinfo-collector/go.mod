module github.com/yi-nology/manage-agent/plugins/sysinfo-collector

go 1.25.9

require (
	gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol v0.0.0-20260612085435-10fa3415a2cc
	github.com/go-ini/ini v1.67.0
	github.com/shirou/gopsutil/v3 v3.24.3
	github.com/yi-nology/manage-agent/plugins/sdk v0.0.0
)

require (
	github.com/go-ole/go-ole v1.2.6 // indirect
	github.com/lufia/plan9stats v0.0.0-20211012122336-39d0f177ccd0 // indirect
	github.com/power-devops/perfstat v0.0.0-20210106213030-5aafc221ea8c // indirect
	github.com/shoenig/go-m1cpu v0.1.6 // indirect
	github.com/tklauser/go-sysconf v0.3.12 // indirect
	github.com/tklauser/numcpus v0.6.1 // indirect
	github.com/yusufpapurcu/wmi v1.2.4 // indirect
	golang.org/x/sys v0.18.0 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
)

replace github.com/yi-nology/manage-agent/plugins/sdk => ../sdk
