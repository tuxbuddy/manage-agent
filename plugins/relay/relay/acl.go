package relay

import (
	"fmt"
	"strings"

	"github.com/tuxbuddy/manage-agent/plugins/relay/config"
)

// authorizeOpen 按节点配置的 ACL 规则裁决一次 OPEN：deny 规则优先，命中任一
// allow 规则放行，否则默认拒绝（ACL 关闭时直接放行，保持 r32 行为）。
func (n *Node) authorizeOpen(origin, target, service string) error {
	if !n.cfg.ACL.Enabled {
		return nil
	}
	origin = strings.TrimSpace(origin)
	target = strings.TrimSpace(target)
	service = strings.TrimSpace(service)
	allowed := false
	for _, rule := range n.cfg.ACL.Rules {
		if !rule.IsEnabled() {
			continue
		}
		if !aclRuleMatches(rule, origin, target, service) {
			continue
		}
		if strings.ToLower(strings.TrimSpace(rule.Action)) == "deny" {
			return &RelayError{Code: ErrCodeDenied,
				Message: fmt.Sprintf("relay ACL denied origin %q to %q service %q", origin, target, service)}
		}
		allowed = true
	}
	if !allowed {
		return &RelayError{Code: ErrCodeDenied,
			Message: fmt.Sprintf("relay ACL default deny: origin %q to %q service %q", origin, target, service)}
	}
	return nil
}

func aclRuleMatches(rule config.ACLRule, origin, target, service string) bool {
	if !IsPrefix(rule.SourcePrefix, origin) {
		return false
	}
	if !IsPrefix(rule.TargetPrefix, target) {
		return false
	}
	if len(rule.Services) == 0 {
		return true
	}
	for _, svc := range rule.Services {
		if strings.TrimSpace(svc) == service {
			return true
		}
	}
	return false
}
