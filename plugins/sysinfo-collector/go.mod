module github.com/tuxbuddy/manage-agent/plugins/sysinfo-collector

go 1.27.0

require (
	github.com/go-ini/ini v1.67.0
	github.com/shirou/gopsutil/v3 v3.24.5
	github.com/tuxbuddy/manage-agent/plugins/protocol v0.0.0
	github.com/tuxbuddy/manage-agent/plugins/sdk v0.0.0
)

require (
	github.com/go-ole/go-ole v1.3.0 // indirect
	github.com/lufia/plan9stats v0.0.0-20261101121723-be84dd9509a0 // indirect
	github.com/power-devops/perfstat v0.0.0-20260916203055-22a1a467d9f0 // indirect
	github.com/shoenig/go-m1cpu v0.2.4 // indirect
	github.com/tklauser/go-sysconf v0.4.0 // indirect
	github.com/tklauser/numcpus v0.12.0 // indirect
	github.com/yusufpapurcu/wmi v1.2.4 // indirect
	golang.org/x/sys v0.51.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace (
	github.com/tuxbuddy/manage-agent/plugins/protocol => ../protocol
	github.com/tuxbuddy/manage-agent/plugins/sdk => ../sdk
)
