package kernel

import (
	"strings"
	"testing"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk/matcher"

	"github.com/tuxbuddy/manage-agent/plugins/kernel-monitor/config"
)

// vmstatFixture 是真实形态的 /proc/vmstat 样本：覆盖默认白名单 25 字段，
// 并混入若干白名单外字段（nr_free_cma / workingset_refault_file /
// compact_migrate_scanned）验证默认裁剪。
const vmstatFixture = `nr_free_pages 234567
nr_zone_active_anon 12345
nr_zone_inactive_anon 23456
nr_zone_active_file 34567
nr_zone_inactive_file 45678
nr_inactive_anon 23456
nr_active_anon 12345
nr_inactive_file 45678
nr_active_file 34567
nr_unevictable 12
nr_mlock 12
nr_shmem 4096
nr_slab_reclaimable 20480
nr_slab_unreclaimable 10240
nr_page_table 8192
nr_dirty 512
nr_writeback 64
nr_free_cma 32
pgfault 1234567
pgmajfault 890
pgpgin 234560
pgpgout 134560
pswpin 12
pswpout 34
pgsteal_kswapd 456789
pgsteal_direct 12345
pgscan_kswapd 567890
pgscan_direct 23456
allocstall 67
thp_fault_alloc 89
thp_collapse_alloc 10
workingset_refault_file 1111
compact_migrate_scanned 2222
`

// namesOf 把指标名收集成集合。
func namesOf(metrics []*agent.Metric) map[string]bool {
	got := map[string]bool{}
	for _, m := range metrics {
		got[m.Name] = true
	}
	return got
}

func TestParseVmstat_DefaultWhitelist(t *testing.T) {
	cfg := &config.AppConfig{}
	task := NewVmstatTask(cfg)

	fields, err := ParseVmstat(vmstatFixture)
	if err != nil {
		t.Fatalf("ParseVmstat: %v", err)
	}
	got := namesOf(task.ToMetrics(fields, 1))

	// 默认白名单 25 字段全部产出
	for _, f := range DefaultVmstatFields {
		if !got["kernel_monitor.vmstat."+f] {
			t.Errorf("default field %s missing", f)
		}
	}
	// 白名单外字段默认不产出（基数纪律）
	for _, f := range []string{"nr_free_cma", "workingset_refault_file", "compact_migrate_scanned", "nr_zone_active_anon"} {
		if got["kernel_monitor.vmstat."+f] {
			t.Errorf("non-whitelist field %s must be dropped by default", f)
		}
	}
	// 总数 = 默认白名单数（夹具里白名单字段全在）
	if len(got) != len(DefaultVmstatFields) {
		t.Errorf("emitted %d metrics, want %d", len(got), len(DefaultVmstatFields))
	}
}

func TestParseVmstat_MissingFieldAbsentNotZero(t *testing.T) {
	cfg := &config.AppConfig{}
	task := NewVmstatTask(cfg)
	// 夹具只含 1 个白名单字段：其余字段缺席（不伪造 0）
	fields, err := ParseVmstat("nr_free_pages 100\n")
	if err != nil {
		t.Fatalf("ParseVmstat: %v", err)
	}
	got := namesOf(task.ToMetrics(fields, 1))
	if len(got) != 1 || !got["kernel_monitor.vmstat.nr_free_pages"] {
		t.Errorf("want only nr_free_pages, got %v", got)
	}
}

func TestParseVmstat_FullSetViaConfig(t *testing.T) {
	// included: [".*"] 显式打开全集（#76 D2：默认白名单、全集显式配置开）
	cfg := &config.AppConfig{}
	cfg.Filters = map[string]matcher.FilterSpec{"vmstat": {Included: []string{".*"}}}
	task := NewVmstatTask(cfg)

	fields, err := ParseVmstat(vmstatFixture)
	if err != nil {
		t.Fatalf("ParseVmstat: %v", err)
	}
	got := namesOf(task.ToMetrics(fields, 1))
	if !got["kernel_monitor.vmstat.workingset_refault_file"] {
		t.Errorf("full set should include non-whitelist fields, got %v", got)
	}
	if len(got) != len(fields) {
		t.Errorf("emitted %d, want all %d parsed fields", len(got), len(fields))
	}
}

func TestParseVmstat_ExcludeOverridesDefault(t *testing.T) {
	cfg := &config.AppConfig{}
	cfg.Filters = map[string]matcher.FilterSpec{"vmstat": {Excluded: []string{"^nr_shmem$"}}}
	task := NewVmstatTask(cfg)

	fields, err := ParseVmstat(vmstatFixture)
	if err != nil {
		t.Fatalf("ParseVmstat: %v", err)
	}
	got := namesOf(task.ToMetrics(fields, 1))
	if got["kernel_monitor.vmstat.nr_shmem"] {
		t.Errorf("excluded field nr_shmem must be dropped (exclude wins)")
	}
	if !got["kernel_monitor.vmstat.nr_free_pages"] {
		t.Errorf("other default fields must survive")
	}
}

func TestParseVmstat_RealShapedValues(t *testing.T) {
	fields, err := ParseVmstat(vmstatFixture)
	if err != nil {
		t.Fatalf("ParseVmstat: %v", err)
	}
	if fields["nr_free_pages"] != 234567 || fields["pgfault"] != 1234567 {
		t.Errorf("parsed values wrong: nr_free_pages=%d pgfault=%d",
			fields["nr_free_pages"], fields["pgfault"])
	}
	// 非法行被跳过但不整体失败
	if _, err := ParseVmstat(strings.Repeat("garbage\n", 3)); err == nil {
		t.Errorf("all-garbage input should error")
	}
}
