package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mzyy94/airscap/internal/vens"
)

// testJPEG returns a minimal valid JPEG so GeneratePDF can decode it.
func testJPEG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	for y := 0; y < 8; y++ {
		for x := 0; x < 8; x++ {
			img.Set(x, y, color.RGBA{R: 200, G: 200, B: 200, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 50}); err != nil {
		t.Fatalf("encode test JPEG: %v", err)
	}
	return buf.Bytes()
}

func testPages(t *testing.T, sheets int, duplex bool) []vens.Page {
	t.Helper()
	data := testJPEG(t)
	var pages []vens.Page
	for s := 0; s < sheets; s++ {
		pages = append(pages, vens.Page{Sheet: s, Side: 0, JPEG: data})
		if duplex {
			pages = append(pages, vens.Page{Sheet: s, Side: 1, JPEG: data})
		}
	}
	return pages
}

func readMarker(t *testing.T, dir, jobID string) completionMarker {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, completionMarkerName(jobID)))
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	var m completionMarker
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode marker: %v", err)
	}
	return m
}

func assertNoMarker(t *testing.T, dir, jobID string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, completionMarkerName(jobID))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker must not exist for a partial/error job, stat err=%v", err)
	}
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestSaveJobOutputPDFSuccessWritesMarker(t *testing.T) {
	dir := t.TempDir()
	pages := testPages(t, 3, true) // 3 sheets duplex = 6 pages

	n, err := saveJobOutput(dir, "job1", "application/pdf", pages, 300, false, nil, nil)
	if err != nil {
		t.Fatalf("saveJobOutput: %v", err)
	}
	if n != 6 {
		t.Fatalf("pages = %d, want 6", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "scan_job1.pdf")); err != nil {
		t.Fatalf("PDF not written: %v", err)
	}

	m := readMarker(t, dir, "job1")
	if m.JobID != "job1" || m.Pages != 6 {
		t.Fatalf("marker = %+v", m)
	}
	if len(m.Files) != 1 || m.Files[0] != "scan_job1.pdf" {
		t.Fatalf("marker files = %v", m.Files)
	}
	if m.Completed == "" {
		t.Fatal("marker completed timestamp empty")
	}
	assertNoTempFiles(t, dir)
}

func TestSaveJobOutputImagesSuccessWritesMarkerInPageOrder(t *testing.T) {
	dir := t.TempDir()
	pages := testPages(t, 2, true) // 4 pages

	n, err := saveJobOutput(dir, "job2", "image/jpeg", pages, 300, false, nil, nil)
	if err != nil {
		t.Fatalf("saveJobOutput: %v", err)
	}
	if n != 4 {
		t.Fatalf("pages = %d, want 4", n)
	}

	m := readMarker(t, dir, "job2")
	want := []string{"scan_job2_001.jpg", "scan_job2_002.jpg", "scan_job2_003.jpg", "scan_job2_004.jpg"}
	if len(m.Files) != len(want) {
		t.Fatalf("marker files = %v, want %v", m.Files, want)
	}
	for i := range want {
		if m.Files[i] != want[i] {
			t.Fatalf("marker files[%d] = %s, want %s", i, m.Files[i], want[i])
		}
		if _, err := os.Stat(filepath.Join(dir, want[i])); err != nil {
			t.Fatalf("page file missing: %v", err)
		}
	}
	assertNoTempFiles(t, dir)
}

func TestSaveJobOutputPartialScanRetainsPagesWithoutMarker(t *testing.T) {
	dir := t.TempDir()
	pages := testPages(t, 2, false) // scanner "hung" after 2 sheets
	scanErr := errors.New("scanner: multi-feed detected")

	n, err := saveJobOutput(dir, "job3", "application/pdf", pages, 300, false, nil, scanErr)
	if err == nil {
		t.Fatal("expected error to be propagated for partial scan")
	}
	if !errors.Is(err, scanErr) {
		t.Fatalf("error should wrap scanErr, got %v", err)
	}
	if n != 2 {
		t.Fatalf("pages = %d, want 2", n)
	}
	// Partial result is retained ...
	if _, err := os.Stat(filepath.Join(dir, "scan_job3.pdf")); err != nil {
		t.Fatalf("partial PDF must be retained: %v", err)
	}
	// ... but never receives a completion marker.
	assertNoMarker(t, dir, "job3")
	assertNoTempFiles(t, dir)
}

func TestSaveJobOutputPartialImagesRetainsPagesWithoutMarker(t *testing.T) {
	dir := t.TempDir()
	pages := testPages(t, 1, true)
	scanErr := errors.New("scanner: paper jam")

	_, err := saveJobOutput(dir, "job4", "image/jpeg", pages, 300, false, nil, scanErr)
	if !errors.Is(err, scanErr) {
		t.Fatalf("error should wrap scanErr, got %v", err)
	}
	for _, f := range []string{"scan_job4_001.jpg", "scan_job4_002.jpg"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("partial page must be retained: %v", err)
		}
	}
	assertNoMarker(t, dir, "job4")
}

func TestSaveJobOutputWriteFailureNoMarker(t *testing.T) {
	dir := t.TempDir()
	// Make the target unwritable so writeFileAtomic fails.
	if err := os.Chmod(dir, 0555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0755) })
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}

	pages := testPages(t, 1, false)
	_, err := saveJobOutput(dir, "job5", "application/pdf", pages, 300, false, nil, nil)
	if err == nil {
		t.Fatal("expected write error")
	}
	assertNoMarker(t, dir, "job5")
}

func TestSaveJobOutputBWUsesTiffExtension(t *testing.T) {
	dir := t.TempDir()
	// In BW mode the page payload is TIFF; the raw bytes are opaque to the
	// image branch, so any payload is fine here.
	pages := []vens.Page{{Sheet: 0, Side: 0, JPEG: []byte("not-really-tiff")}}

	if _, err := saveJobOutput(dir, "job6", "image/tiff", pages, 300, true, nil, nil); err != nil {
		t.Fatalf("saveJobOutput: %v", err)
	}
	m := readMarker(t, dir, "job6")
	if len(m.Files) != 1 || m.Files[0] != "scan_job6_001.tiff" {
		t.Fatalf("marker files = %v", m.Files)
	}
}

func TestWriteFileAtomicReplacesExistingAndLeavesNoTemp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.bin")
	if err := writeFileAtomic(path, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new" {
		t.Fatalf("content = %q, want %q", got, "new")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0644 {
		t.Fatalf("perm = %o, want 0644", info.Mode().Perm())
	}
	assertNoTempFiles(t, dir)
}

func TestNewJobIDIsUniqueForImmediateCalls(t *testing.T) {
	first, err := newJobID()
	if err != nil {
		t.Fatalf("first job ID: %v", err)
	}
	second, err := newJobID()
	if err != nil {
		t.Fatalf("second job ID: %v", err)
	}
	if first == second {
		t.Fatalf("immediate job IDs collided: %q", first)
	}
	if completionMarkerName(first) == completionMarkerName(second) {
		t.Fatal("immediate jobs produced the same marker filename")
	}
}

func TestCompletionMarkerName(t *testing.T) {
	if got := completionMarkerName("20260906_101500"); got != "scan_20260906_101500.done" {
		t.Fatalf("got %s", got)
	}
}
