package httpreport

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
)

type countingReader struct {
	reads atomic.Int64
}

func (r *countingReader) Read([]byte) (int, error) {
	r.reads.Add(1)
	return 0, io.EOF
}

func TestUploadArtifactRequestBuildFailureDoesNotReadSource(t *testing.T) {
	client := &Client{baseURL: "://bad"}
	src := &countingReader{}
	_, err := client.UploadArtifact(context.Background(), 42, "name", "fixture.rpm", src, 0)
	if err == nil {
		t.Fatal("expected request construction error for invalid base URL")
	}
	if got := src.reads.Load(); got != 0 {
		t.Fatalf("source reader was consumed %d time(s) before request setup succeeded", got)
	}
}
