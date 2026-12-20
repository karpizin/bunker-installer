// Reproduce only the two exact signed Ubuntu base layers of the AMD 1.2 kit.
package main

import (
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/klauspost/pgzip"
)

type pin struct {
	upstream, diff, target            string
	upstreamSize, rawSize, targetSize int64
}

var pins = map[string]pin{
	"small": {
		"061e132f606220c8d42ae98242ab863bbc69f6f6c8c843fe203da74664d22264",
		"2faec1a7ba5675d02a8054de36490762767e2835908df06b02bb211480fea98c",
		"7b2a702766e39a23c641437df6cb8a2e27c8542896a5073fc0336c74d406f82b",
		407, 10240, 390,
	},
	"large": {
		"07873f573b71b12308b6c7fe38318dd9970613a2c6bc77b3bfe5cb60a7bee04f",
		"3c7800c452bd4c947dec045a278222202f8c9ab67626452146456aa02ca85676",
		"f0a83ec6cc7eabbfc9a62e453cc72a0850c891ee290f72e3caf7791ac87515d2",
		42167406, 113018880, 41862408,
	},
}

type counted struct {
	writer io.Writer
	n      int64
}

func (c *counted) Write(b []byte) (int, error) {
	n, err := c.writer.Write(b)
	c.n += int64(n)
	return n, err
}

func run(p pin, input io.ReadSeeker, output io.Writer) error {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(input, p.upstreamSize+1))
	if err != nil || n != p.upstreamSize || fmt.Sprintf("%x", h.Sum(nil)) != p.upstream {
		return fmt.Errorf("upstream layer pin differs")
	}
	if _, err = input.Seek(0, io.SeekStart); err != nil {
		return err
	}
	reader, err := gzip.NewReader(input)
	if err != nil {
		return err
	}
	defer reader.Close()
	rawHash, targetHash := sha256.New(), sha256.New()
	counter := &counted{writer: io.MultiWriter(output, targetHash)}
	writer, err := pgzip.NewWriterLevel(counter, gzip.DefaultCompression)
	if err != nil {
		return err
	}
	if err = writer.SetConcurrency(1<<20, 2); err != nil {
		return err
	}
	writer.ModTime = time.Unix(2288912640, 0)
	writer.OS = 255
	n, err = io.Copy(writer, io.TeeReader(io.LimitReader(reader, p.rawSize+1), rawHash))
	closeErr := writer.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if n != p.rawSize || fmt.Sprintf("%x", rawHash.Sum(nil)) != p.diff {
		return fmt.Errorf("base layer diff pin differs")
	}
	if counter.n != p.targetSize || fmt.Sprintf("%x", targetHash.Sum(nil)) != p.target {
		return fmt.Errorf("recompressed layer pin differs")
	}
	return nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: amd-base-recompress small|large upstream-blob")
		os.Exit(2)
	}
	p, ok := pins[os.Args[1]]
	if !ok {
		fmt.Fprintln(os.Stderr, "unknown base layer")
		os.Exit(2)
	}
	f, err := os.Open(os.Args[2])
	if err == nil {
		defer f.Close()
		err = run(p, f, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "base reconstruction refused:", err)
		os.Exit(2)
	}
}
