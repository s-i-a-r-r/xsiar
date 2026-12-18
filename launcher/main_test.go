package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestTool(t *testing.T) {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	f, e := w.Create("uv-1.data/scripts/uv")
	if e != nil {
		t.Fatal(e)
	}
	f.Write([]byte("test"))
	w.Close()
	raw := b.Bytes()
	sum := fmt.Sprintf("%x", sha256.Sum256(raw))
	if _, err := tool(raw, "untrusted", "uv"); err == nil {
		t.Fatal("accepted incorrect hash")
	}
	if _, err := tool(raw, sum, "other"); err == nil {
		t.Fatal("accepted missing executable")
	}
	if data, err := tool(raw, sum, "uv"); err != nil || string(data) != "test" {
		t.Fatal(err)
	}
}
