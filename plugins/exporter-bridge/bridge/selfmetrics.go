package bridge

// 自观测指标名（#75 纪律：有界标签，恒输出/失败带原因，不静默）。
// 全部带标签 exporter=<实例名>；disabled 实例不产生任何自观测序列。
const (
	// MetricExporterUp 实例处于运行态（exec 型 = 子进程健康）。
	MetricExporterUp = "exporter_bridge.exporter_up"
	// MetricExporterUnsupported 实例被拒绝/能力缺失（reason 标签 = 原因码）。
	MetricExporterUnsupported = "exporter_bridge.exporter_unsupported"
	// MetricScrapeDuration 单轮抓取耗时（秒）。
	MetricScrapeDuration = "exporter_bridge.scrape_duration_seconds"
	// MetricScrapeSuccess 单轮抓取成功 1/失败 0。
	MetricScrapeSuccess = "exporter_bridge.scrape_success"
	// MetricScrapeError 失败原因文本（仅失败轮输出）。
	MetricScrapeError = "exporter_bridge.scrape_error"
	// MetricScrapeSeries 单轮导出序列数（过滤/截断后）。
	MetricScrapeSeries = "exporter_bridge.scrape_series"
	// MetricScrapeDroppedTotal 累计被 max_series 截断的序列数。
	MetricScrapeDroppedTotal = "exporter_bridge.scrape_dropped_total"
	// MetricScrapeSkippedTotal 累计未展开的 histogram/summary 样本数
	//（kind=histogram|summary）。
	MetricScrapeSkippedTotal = "exporter_bridge.scrape_skipped_total"
	// MetricProbeScrapeSuccess 单次拨测调度成功 1/失败 0（blackbox 自身
	// 不可达；拨测结果本身用上游 probe_success，不混淆）。
	MetricProbeScrapeSuccess = "exporter_bridge.probe_scrape_success"
	// MetricProbeScrapeDuration 单次拨测调度耗时（秒）。
	MetricProbeScrapeDuration = "exporter_bridge.probe_scrape_duration_seconds"
	// MetricProbeError 拨测调度失败原因文本（仅失败轮输出）。
	MetricProbeError = "exporter_bridge.probe_error"
)
