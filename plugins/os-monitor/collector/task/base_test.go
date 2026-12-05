package task

import (
	"testing"
	"time"
)

func TestBaseTask_GetName(t *testing.T) {
	bt := &BaseTask{Name: "demo"}
	if bt.GetName() != "demo" {
		t.Errorf("GetName = %q, want demo", bt.GetName())
	}
}

func TestBaseTask_UpdateLastRunTime(t *testing.T) {
	bt := &BaseTask{}
	now := time.Now()
	bt.UpdateLastRunTime(now)
	if !bt.LastRunTime.Equal(now) {
		t.Errorf("LastRunTime = %v, want %v", bt.LastRunTime, now)
	}
}

func TestBaseTask_IsTrigger(t *testing.T) {
	now := time.Now()

	cases := []struct {
		name     string
		interval int
		last     time.Time
		current  time.Time
		want     bool
	}{
		{"interval=0 disables", 0, now.Add(-time.Hour), now, false},
		{"negative interval disables", -1, now.Add(-time.Hour), now, false},
		{"not yet reached", 10, now.Add(-5 * time.Second), now, false},
		{"exactly reached", 10, now.Add(-10 * time.Second), now, true},
		{"already passed", 10, now.Add(-30 * time.Second), now, true},
		{"zero last time triggers (long ago)", 5, time.Time{}, now, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bt := &BaseTask{
				Name:        "t",
				Interval:    c.interval,
				LastRunTime: c.last,
			}
			if got := bt.IsTrigger(c.current); got != c.want {
				t.Errorf("IsTrigger = %v, want %v", got, c.want)
			}
		})
	}
}
