package disk

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/collector/task"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/config"
	"github.com/yi-nology/manage-agent/plugins/os-monitor/utils"
)

// IoUtilTask 磁盘IO利用率采集任务
type IoUtilTask struct {
	task.BaseTask
	cfg       *config.AppConfig
	lastCount map[string]*ioCount
}

// NewIoUtilTask 创建磁盘IO利用率采集任务
func NewIoUtilTask(cfg *config.AppConfig) *IoUtilTask {
	return &IoUtilTask{
		BaseTask: task.BaseTask{
			Name:        "disk_io_util",
			Interval:    cfg.Disk.Util.Interval,
			LastRunTime: time.Time{},
		},
		cfg: cfg,
	}
}

// ioCount 磁盘IO统计信息（来自 /proc/diskstats 的一行）
type ioCount struct {
	Major             string
	Minor             string
	Name              string
	ReadCompleted     float32
	ReadMerged        float32
	SectorsRead       float32
	TimeSpentRead     float32
	WriteCompleted    float32
	WriteMerge        float32
	SectorsWritten    float32
	TimeSpentWriting  float32
	IoInProgress      float32
	TimeSpendIo       float32
	WeightTimeSpentIo float32
}

// DoCollect 收集磁盘IO利用率数据
func (t *IoUtilTask) DoCollect(ts time.Time) ([]*agent.Metric, error) {
	currentCounts, err := t.getIoCounts()
	if err != nil {
		return nil, err
	}
	defer func() {
		t.lastCount = currentCounts
	}()

	// 首次运行，只记录基线
	if len(t.lastCount) == 0 {
		return nil, fmt.Errorf("first run, skip")
	}

	tsDiffInSec := float32(ts.Sub(t.LastRunTime).Seconds())

	if tsDiffInSec <= 0 {
		return nil, fmt.Errorf("invalid time duration")
	}

	var metrics []*agent.Metric
	tsNs := uint64(ts.UnixNano())
	for name, current := range currentCounts {
		last, ok := t.lastCount[name]
		if !ok {
			continue
		}
		metrics = append(metrics, calcIoUtilMetrics(name, last, current, tsDiffInSec, tsNs)...)
	}

	if len(metrics) == 0 {
		return nil, fmt.Errorf("no disk io metrics collected")
	}

	return metrics, nil
}

// getIoCounts 从 /proc/diskstats 读取并过滤出物理磁盘的 IO 统计
func (t *IoUtilTask) getIoCounts() (map[string]*ioCount, error) {
	content, err := utils.ReadFile("/proc/diskstats")
	if err != nil {
		return nil, err
	}

	res := map[string]*ioCount{}
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		item := &ioCount{}
		if err := item.FromLine(line); err != nil {
			continue
		}
		// 仅采集物理磁盘，跳过 loop/ram/dm-/sr 等虚拟设备
		if !isPhysicalDevice(item.Name) {
			continue
		}
		res[item.Name] = item
	}
	return res, nil
}

// calcIoUtilMetrics 计算单块磁盘的 IO 利用率相关指标
func calcIoUtilMetrics(name string, last, current *ioCount, tsDiffInSec float32, tsNs uint64) []*agent.Metric {
	diffTimeSpendIo := current.TimeSpendIo - last.TimeSpendIo
	diffNrIos := (current.ReadCompleted + current.WriteCompleted) - (last.ReadCompleted + last.WriteCompleted)
	diffTicks := (current.TimeSpentRead - last.TimeSpentRead) + (current.TimeSpentWriting - last.TimeSpentWriting)
	diffSector := (current.SectorsRead + current.SectorsWritten) - (last.SectorsRead + last.SectorsWritten)

	// util (%)
	var util float32 = 0.0
	if diffTimeSpendIo > 0 && tsDiffInSec > 0 {
		util = diffTimeSpendIo / (1000.0 * tsDiffInSec) * 100.0
	}

	var arqSector float32 = 0.0
	var awaitTime float32 = 0.0
	var svctmTime float32 = 0.0
	if diffNrIos > 0 && tsDiffInSec > 0 {
		arqSector = diffSector / diffNrIos
		awaitTime = diffTicks / diffNrIos
		svctmTime = util / (diffNrIos * 100 / (1000.0 * tsDiffInSec))
	}

	readCompleted := current.ReadCompleted - last.ReadCompleted
	if readCompleted < 0 {
		readCompleted = 0.0
	}
	writeCompleted := current.WriteCompleted - last.WriteCompleted
	if writeCompleted < 0 {
		writeCompleted = 0.0
	}
	sectorWritten := current.SectorsWritten - last.SectorsWritten
	if sectorWritten < 0 {
		sectorWritten = 0.0
	}
	sectorRead := current.SectorsRead - last.SectorsRead
	if sectorRead < 0 {
		sectorRead = 0.0
	}

	// 转为 float64 并取地址（每个 metric 独立变量，避免共享指针）
	utilF := float64(util)
	arqSectorF := float64(arqSector)
	awaitTimeF := float64(awaitTime)
	svctmTimeF := float64(svctmTime)
	readCompletedF := float64(readCompleted)
	writeCompletedF := float64(writeCompleted)
	sectorWrittenF := float64(sectorWritten)
	sectorReadF := float64(sectorRead)

	tags := map[string]string{"device": name}
	return []*agent.Metric{
		{Name: "disk_util", NumValue: &utilF, TsNs: tsNs, Tags: tags},
		{Name: "arq_sector", NumValue: &arqSectorF, TsNs: tsNs, Tags: tags},
		{Name: "await_time", NumValue: &awaitTimeF, TsNs: tsNs, Tags: tags},
		{Name: "svctm_time", NumValue: &svctmTimeF, TsNs: tsNs, Tags: tags},
		{Name: "read_completed", NumValue: &readCompletedF, TsNs: tsNs, Tags: tags},
		{Name: "write_completed", NumValue: &writeCompletedF, TsNs: tsNs, Tags: tags},
		{Name: "sector_read", NumValue: &sectorReadF, TsNs: tsNs, Tags: tags},
		{Name: "sector_written", NumValue: &sectorWrittenF, TsNs: tsNs, Tags: tags},
	}
}

// parseFloat32 将字符串转换为float32
func parseFloat32(s string) (float32, error) {
	val, err := strconv.ParseFloat(s, 32)
	return float32(val), err
}

// FromLine 从一行中获取io count
func (obj *ioCount) FromLine(line string) error {
	fields := strings.Fields(line)
	if len(fields) < 14 {
		return fmt.Errorf("size error")
	}
	var err error
	obj.Major = fields[0]
	obj.Minor = fields[1]
	obj.Name = fields[2]

	obj.ReadCompleted, err = parseFloat32(fields[3])
	if err != nil {
		return err
	}

	obj.ReadMerged, err = parseFloat32(fields[4])
	if err != nil {
		return err
	}

	obj.SectorsRead, err = parseFloat32(fields[5])
	if err != nil {
		return err
	}

	obj.TimeSpentRead, err = parseFloat32(fields[6])
	if err != nil {
		return err
	}

	obj.WriteCompleted, err = parseFloat32(fields[7])
	if err != nil {
		return err
	}

	obj.WriteMerge, err = parseFloat32(fields[8])
	if err != nil {
		return err
	}

	obj.SectorsWritten, err = parseFloat32(fields[9])
	if err != nil {
		return err
	}

	obj.TimeSpentWriting, err = parseFloat32(fields[10])
	if err != nil {
		return err
	}

	obj.IoInProgress, err = parseFloat32(fields[11])
	if err != nil {
		return err
	}

	obj.TimeSpendIo, err = parseFloat32(fields[12])
	if err != nil {
		return err
	}

	obj.WeightTimeSpentIo, err = parseFloat32(fields[13])
	if err != nil {
		return err
	}
	return nil
}

// isPhysicalDevice 判断是否为物理设备
func isPhysicalDevice(device string) bool {
	// 跳过虚拟设备和特殊设备
	skipPrefixes := []string{
		"loop",   // loop设备
		"dm-",    // device mapper
		"ram",    // ram设备
		"zram",   // zram设备
		"sr",     // CD-ROM
		"fd",     // floppy
		"nbd",    // network block device
		"md",     // RAID设备
		"bcache", // bcache设备
		"lvm",    // LVM设备
	}

	for _, prefix := range skipPrefixes {
		if strings.HasPrefix(device, prefix) {
			return false
		}
	}

	return true
}
