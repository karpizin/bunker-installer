package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/klauspost/pgzip"
)

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

func TestRecompressionChecksBothPins(t *testing.T) {
	raw := bytes.Repeat([]byte("fixture data\n"), 10000)
	var upstream, expected, actual bytes.Buffer
	z := gzip.NewWriter(&upstream)
	z.Write(raw)
	z.Close()
	p := pgzip.NewWriter(&expected)
	p.SetConcurrency(1<<20, 2)
	p.ModTime = time.Unix(2288912640, 0)
	p.OS = 255
	p.Write(raw)
	p.Close()
	fixture := pin{digest(upstream.Bytes()), digest(raw), digest(expected.Bytes()), int64(upstream.Len()), int64(len(raw)), int64(expected.Len())}
	if err := run(fixture, bytes.NewReader(upstream.Bytes()), &actual); err != nil || !bytes.Equal(actual.Bytes(), expected.Bytes()) {
		t.Fatalf("fixture differs: %v", err)
	}
	actual.Reset()
	fixture.upstream = digest([]byte("wrong"))
	if err := run(fixture, bytes.NewReader(upstream.Bytes()), &actual); err == nil || actual.Len() != 0 {
		t.Fatal("incorrect upstream pin was written")
	}
}
