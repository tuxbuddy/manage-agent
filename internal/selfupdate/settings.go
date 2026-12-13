package selfupdate

import (
	"sync"
	"time"
)

// Settings 承载自更新通道里可热生效的参数。
//
// 配置下发走 config.Applier：只有显式 RegisterHot 登记过的字段才会热生效，
// 未登记字段老实回 PENDING_RESTART（见规格 §10）。本结构就是那几个
// 已登记字段的运行态载体。
type Settings struct {
	mu           sync.RWMutex
	enabled      bool
	channel      string
	pollInterval time.Duration
	maxVersion   string
}

// NewSettings 构造一份运行态设置。
func NewSettings(enabled bool, channel string, pollInterval time.Duration, maxVersion string) *Settings {
	return &Settings{
		enabled:      enabled,
		channel:      channel,
		pollInterval: pollInterval,
		maxVersion:   maxVersion,
	}
}

// SettingsView 是设置的一次性快照。
type SettingsView struct {
	Enabled      bool
	Channel      string
	PollInterval time.Duration
	MaxVersion   string
}

// Snapshot 返回当前设置。
func (s *Settings) Snapshot() SettingsView {
	if s == nil {
		return SettingsView{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return SettingsView{
		Enabled:      s.enabled,
		Channel:      s.channel,
		PollInterval: s.pollInterval,
		MaxVersion:   s.maxVersion,
	}
}

// SetEnabled 设置总开关。
func (s *Settings) SetEnabled(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enabled = v
}

// SetChannel 设置通道。
func (s *Settings) SetChannel(v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.channel = v
}

// SetPollInterval 设置轮询周期。
func (s *Settings) SetPollInterval(v time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pollInterval = v
}

// SetMaxVersion 设置版本上限。
func (s *Settings) SetMaxVersion(v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxVersion = v
}
