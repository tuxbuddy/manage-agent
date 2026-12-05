package main

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strings"

	pb "gitee.com/OpenCloudOS/ocmanager/manager/backend/protocol/agent"
	"github.com/yi-nology/manage-agent/plugins/sysinfo-collector/osinfo"
)

// 软件源配置的默认位置。
const (
	aptSourceListPath = "/etc/apt/sources.list"
	aptSourcePartsDir = "/etc/apt/sources.list.d"
	yumReposDir       = "/etc/yum.repos.d"
)

// aptSource 描述一个 deb 仓库条目，已按 suite / component 展开。
type aptSource struct {
	// sector 是来源文件名（不含扩展名），对应 yum .repo 的 section 名
	sector string
	uri    string
	suite  string
	// component 在扁平仓库（只有 suite）时为空
	component string
	// signedBy 是 Signed-By / signed-by 指定的密钥路径，未指定时为空
	signedBy string
}

// name 返回 suite/component 形式的仓库描述，对应 yum .repo 的 name。
func (s aptSource) name() string {
	if s.component == "" {
		return s.suite
	}
	return s.suite + "/" + s.component
}

// getAptSources 采集 apt 软件源，输出与 getYumRepo 相同形态的 repo 指标：
// StrValue 为仓库 URI，标签 sector 为来源文件、name 为 suite/component、
// enabled 恒为 1、gpg_key 为 signed-by 指定的密钥（gpg_check 随之为 1）。
// paths 可以是 sources.list 文件、.list / .sources 片段或包含片段的目录。
func getAptSources(paths ...string) []*pb.Metric {
	sources := collectAptSources(paths)
	metrics := make([]*pb.Metric, 0, len(sources))
	for _, src := range sources {
		uri, name, key := src.uri, src.name(), src.signedBy
		gpgCheck := ""
		if key != "" {
			gpgCheck = "1"
		}
		metrics = append(metrics, &pb.Metric{
			Name:     "repo",
			StrValue: &uri,
			Tags: map[string]string{
				"sector":    src.sector,
				"name":      name,
				"enabled":   "1",
				"gpg_check": gpgCheck,
				"gpg_key":   key,
			},
		})
	}
	return metrics
}

// getRepos 采集本机配置的软件源：Debian 系读 apt 源，其余系统读 yum / dnf 的 .repo。
// 两者输出相同形态的 repo 指标。
func getRepos(family osinfo.Family, versionID, arch string) []*pb.Metric {
	if family == osinfo.FamilyDebian {
		return getAptSources(aptSourceListPath, aptSourcePartsDir)
	}
	return getYumRepo(yumReposDir, versionID, arch)
}

// collectAptSources 按传入顺序读取文件；目录只处理 apt 认可的片段文件。
func collectAptSources(paths []string) []aptSource {
	var sources []aptSource
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			sources = append(sources, parseAptSourceFile(path, filepath.Base(path))...)
			continue
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			continue
		}
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		sort.Strings(names)
		for _, name := range names {
			if aptPartFileName(name) {
				sources = append(sources, parseAptSourceFile(filepath.Join(path, name), name)...)
			}
		}
	}
	return sources
}

// aptPartFileName 判断片段目录下的文件名是否会被 apt 读取：
// 仅 .list（单行格式）与 .sources（deb822 格式），忽略隐藏文件与备份文件。
func aptPartFileName(name string) bool {
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".disabled") {
		return false
	}
	return strings.HasSuffix(name, ".list") || strings.HasSuffix(name, ".sources")
}

// parseAptSourceFile 按扩展名选择解析器；sector 取文件名去掉扩展名。
func parseAptSourceFile(path, name string) []aptSource {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	sector := strings.TrimSuffix(name, filepath.Ext(name))
	if strings.HasSuffix(name, ".sources") {
		return parseDeb822Sources(string(content), sector)
	}
	return parseListSources(string(content), sector)
}

// parseListSources 解析 sources.list 的单行格式：
//
//	deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://host/path suite component...
//
// 只保留类型为 deb 的条目（deb-src 为源码仓库，不采集）。
func parseListSources(content, sector string) []aptSource {
	var sources []aptSource
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kind, rest := cutAptField(line)
		if kind != "deb" {
			continue
		}
		options := ""
		if strings.HasPrefix(rest, "[") {
			end := strings.Index(rest, "]")
			if end < 0 {
				continue
			}
			options, rest = rest[1:end], strings.TrimSpace(rest[end+1:])
		}
		uri, remainder := cutAptField(rest)
		suite, remainder := cutAptField(remainder)
		if uri == "" || suite == "" {
			continue
		}
		components := strings.Fields(remainder)
		if len(components) == 0 {
			// 没有-component 的扁平仓库仍要上报一条
			components = []string{""}
		}
		for _, component := range components {
			sources = append(sources, aptSource{
				sector:    sector,
				uri:       uri,
				suite:     suite,
				component: component,
				signedBy:  aptOption(options, "signed-by"),
			})
		}
	}
	return sources
}

// cutAptField 取出首个空白分隔的字段，返回该字段与其后的剩余内容（已去掉左侧空白）。
func cutAptField(s string) (field, rest string) {
	s = strings.TrimLeft(s, " \t")
	if idx := strings.IndexAny(s, " \t"); idx >= 0 {
		return s[:idx], strings.TrimLeft(s[idx+1:], " \t")
	}
	return s, ""
}

// aptOption 在方括号选项串中查找指定选项（如 signed-by）的值，未找到时返回空串。
func aptOption(options, key string) string {
	for _, item := range strings.Fields(options) {
		name, value, found := strings.Cut(item, "=")
		if found && strings.EqualFold(name, key) {
			return value
		}
	}
	return ""
}

// parseDeb822Sources 解析 deb822 格式（.sources 文件）：以空行分隔的 stanza，
// 字段名不区分大小写，值可写在同一行（空格分隔）或缩进续行；字段之间允许夹注释行。
// 只保留 Types 含 deb 且未显式 Enabled: no 的 stanza。
func parseDeb822Sources(content, sector string) []aptSource {
	var sources []aptSource
	for _, stanza := range splitDeb822Stanzas(content) {
		fields := parseDeb822Stanza(stanza)
		if !containsFold(fields["types"], "deb") || strings.EqualFold(firstOr(fields["enabled"], "yes"), "no") {
			continue
		}
		signedBy := firstOr(fields["signed-by"], "")
		for _, uri := range fields["uris"] {
			for _, suite := range fields["suites"] {
				components := fields["components"]
				if len(components) == 0 {
					components = []string{""}
				}
				for _, component := range components {
					sources = append(sources, aptSource{
						sector: sector, uri: uri, suite: suite, component: component, signedBy: signedBy,
					})
				}
			}
		}
	}
	return sources
}

// splitDeb822Stanzas 按空行切分 deb822 内容，去掉纯注释的段落。
func splitDeb822Stanzas(content string) []string {
	var stanzas, current []string
	flush := func() {
		if hasField(current) {
			stanzas = append(stanzas, strings.Join(current, "\n"))
		}
		current = nil
	}
	for _, line := range strings.Split(content, "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		current = append(current, line)
	}
	flush()
	return stanzas
}

// hasField 判断段落中是否至少有一行真正的字段定义。
func hasField(lines []string) bool {
	for _, line := range lines {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") &&
			strings.Contains(line, ":") {
			return true
		}
	}
	return false
}

// parseDeb822Stanza 把一个 stanza 解析为"小写字段名 → 值列表"。
func parseDeb822Stanza(stanza string) map[string][]string {
	fields := make(map[string][]string)
	current := ""
	for _, line := range strings.Split(stanza, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// 续行：缩进且紧跟在某个字段之后
		if line[0] == ' ' || line[0] == '\t' {
			if current != "" {
				fields[current] = append(fields[current], strings.Fields(line)...)
			}
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if !found {
			current = ""
			continue
		}
		current = strings.ToLower(strings.TrimSpace(key))
		fields[current] = append(fields[current], strings.Fields(value)...)
	}
	return fields
}

// containsFold 判断值列表中是否有与 want 不区分大小写相等的项。
func containsFold(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(value, want) {
			return true
		}
	}
	return false
}

// firstOr 返回列表首项，列表为空时返回 fallback。
func firstOr(values []string, fallback string) string {
	if len(values) == 0 {
		return fallback
	}
	return values[0]
}
