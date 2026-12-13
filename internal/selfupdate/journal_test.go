package selfupdate

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestJournal_AppendAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "selfupdate", "journal.jsonl")
	j := &Journal{Path: path}

	e := NewEvent(Event{Event: EventReplaced, ToVersion: "0.3.0", SHA256: "abc"})
	if len(e.ID) != 16 {
		t.Fatalf("event id length = %d, want 16", len(e.ID))
	}
	if err := j.Append(e); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := j.Append(Event{Event: EventSucceeded, ToVersion: "0.3.0"}); err != nil {
		t.Fatalf("append: %v", err)
	}

	events, err := j.Read()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("events = %d, want 2", len(events))
	}
	if events[0].Event != EventReplaced || events[1].Event != EventSucceeded {
		t.Fatalf("unexpected events: %+v", events)
	}
	if events[0].TS.IsZero() {
		t.Fatal("expected timestamp to be filled")
	}
}

func TestJournal_SkipsBrokenLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal.jsonl")
	if err := os.WriteFile(path, []byte("not json\n{\"event\":\"noop\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	events, err := (&Journal{Path: path}).Read()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(events) != 1 || events[0].Event != EventNoop {
		t.Fatalf("unexpected events: %+v", events)
	}
}

func TestEventID_Stable(t *testing.T) {
	e := Event{Event: EventFetched, ToVersion: "0.3.0", SHA256: "abc", TS: time.Unix(1700000000, 0).UTC()}
	if EventID(e) != EventID(e) {
		t.Fatal("event id is not stable")
	}
}
