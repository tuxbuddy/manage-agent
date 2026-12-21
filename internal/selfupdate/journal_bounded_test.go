package selfupdate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJournalReadSkipsOversizedLineAndKeepsFollowingEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	j := &Journal{Path: path}
	if err := j.Append(Event{Event: EventReplaced, ToVersion: "0.6.0", TS: time.Unix(1700000000, 0).UTC()}); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(strings.Repeat("x", maxJournalLineBytes+1024) + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := j.Append(Event{Event: EventSucceeded, ToVersion: "0.6.0", TS: time.Unix(1700000001, 0).UTC()}); err != nil {
		t.Fatal(err)
	}

	events, err := j.Read()
	if err != nil {
		t.Fatalf("Read returned error after oversized line: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2 (oversized line skipped, following event kept)", len(events))
	}
	if events[0].Event != EventReplaced || events[1].Event != EventSucceeded {
		t.Fatalf("unexpected events: %+v", events)
	}
}
