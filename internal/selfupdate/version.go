package selfupdate

import (
	"strconv"
	"strings"
)

// CompareVersions 比较两个语义化版本号：a 小于 b 返回 -1，相等返回 0，
// a 大于 b 返回 1。
//
// 支持：可选的 "v" 前缀、缺省补零的数字段（"1.0" == "1.0.0"）、
// 预发布后缀（"1.0.0-alpha" 低于 "1.0.0"，"alpha.1" 低于 "alpha.2"）。
// 构建元数据（"+..."）不参与比较。无法解析的字符串按 "0.0.0" 处理，
// 这样开发版（version.Version == "dev"）也能被正式版本取代。
func CompareVersions(a, b string) int {
	pa, pb := parseVersion(a), parseVersion(b)
	n := len(pa.nums)
	if len(pb.nums) > n {
		n = len(pb.nums)
	}
	for i := 0; i < n; i++ {
		x, y := 0, 0
		if i < len(pa.nums) {
			x = pa.nums[i]
		}
		if i < len(pb.nums) {
			y = pb.nums[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(pa.pre) == 0 && len(pb.pre) == 0:
		return 0
	case len(pa.pre) == 0:
		return 1
	case len(pb.pre) == 0:
		return -1
	}
	for i := 0; i < len(pa.pre) && i < len(pb.pre); i++ {
		if c := comparePrereleaseSegment(pa.pre[i], pb.pre[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(pa.pre) < len(pb.pre):
		return -1
	case len(pa.pre) > len(pb.pre):
		return 1
	}
	return 0
}

// IsPrerelease 判断版本号是否带预发布后缀（如 1.0.0-alpha）。
func IsPrerelease(v string) bool {
	return len(parseVersion(v).pre) > 0
}

// versionParts 是解析后的版本号：数字段 + 可选预发布段。
type versionParts struct {
	nums []int
	pre  []string
}

// parseVersion 解析版本号；解析失败返回零值（等价于 0.0.0）。
func parseVersion(v string) versionParts {
	s := strings.TrimSpace(v)
	if len(s) > 0 && (s[0] == 'v' || s[0] == 'V') {
		s = s[1:]
	}
	if s == "" {
		return versionParts{}
	}
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var pre []string
	if i := strings.IndexByte(s, '-'); i >= 0 {
		pre = strings.Split(s[i+1:], ".")
		s = s[:i]
	}
	fields := strings.Split(s, ".")
	nums := make([]int, 0, len(fields))
	for _, f := range fields {
		if f == "" {
			return versionParts{}
		}
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 {
			return versionParts{}
		}
		nums = append(nums, n)
	}
	return versionParts{nums: nums, pre: pre}
}

// comparePrereleaseSegment 比较预发布段的一节：纯数字段低于含字母的段。
func comparePrereleaseSegment(x, y string) int {
	xn, xerr := strconv.Atoi(x)
	yn, yerr := strconv.Atoi(y)
	switch {
	case xerr == nil && yerr == nil:
		switch {
		case xn < yn:
			return -1
		case xn > yn:
			return 1
		}
		return 0
	case xerr == nil:
		return -1
	case yerr == nil:
		return 1
	default:
		return strings.Compare(x, y)
	}
}
