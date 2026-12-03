package vgspeed

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestParseCurlLine(t *testing.T) {
	rec := ParseCurlLine("S1 200 8000000 1.500000 0.500000 1")
	if rec == nil {
		t.Fatal("valid line parsed nil")
	}
	if rec.Label != "S1" || rec.Code != 200 || rec.Size != 8000000 ||
		rec.Total != 1.5 || rec.TTFB != 0.5 || rec.Connects != 1 {
		t.Fatalf("record=%+v", rec)
	}
	for _, bad := range []string{"", "S1 200 1 2 3", "S1 x 1 2 3 4", "S1 200 1 x 3 4"} {
		if ParseCurlLine(bad) != nil {
			t.Errorf("parsed garbage %q", bad)
		}
	}
}

func TestSampleMbpsUsesBodyTimeOnly(t *testing.T) {
	got := SampleMbps(CurlRecord{Size: 8000000, Total: 2.0, TTFB: 0.5})
	// 8e6*8/1e6/1.5
	want := 42.666666666666664
	if got != want {
		t.Fatalf("mbps=%v want %v", got, want)
	}
	if SampleMbps(CurlRecord{Size: 10, Total: 1, TTFB: 1}) != 0 {
		t.Fatal("zero body time must be 0")
	}
	if SampleMbps(CurlRecord{Size: 0, Total: 2, TTFB: 1}) != 0 {
		t.Fatal("zero size must be 0")
	}
}

func TestPlanNodeCaps(t *testing.T) {
	cfg := Defaults()
	got := PlanNodeCaps(20, cfg)
	want := []int{3, 5, 6, 6}
	if len(got) != len(want) {
		t.Fatalf("caps=%v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("caps=%v want %v", got, want)
		}
	}
	small := PlanNodeCaps(4, cfg)
	wantSmall := []int{1, 1, 1, 1}
	if len(small) != len(wantSmall) {
		t.Fatalf("small caps=%v want %v", small, wantSmall)
	}
	for i := range wantSmall {
		if small[i] != wantSmall[i] {
			t.Fatalf("small caps=%v want %v", small, wantSmall)
		}
	}
	if got := PlanNodeCaps(0, cfg); len(got) != 0 {
		t.Fatalf("zero budget caps=%v", got)
	}
}

func TestBuildCurlArgs(t *testing.T) {
	cfg := Defaults()
	cfg.WarmURL = "http://warm.test/"
	cfg.SpeedURL = "http://speed.test/"
	cfg.ExternalCommand = []string{"/usr/bin/stdbuf", "-o0"}
	args := BuildCurlArgs(cfg, 34005, []int{3, 5, 6, 6})
	if args[0] != "/usr/bin/stdbuf" || args[1] != "-o0" || args[2] != "curl" {
		t.Fatalf("prefix=%v", args[:3])
	}
	joined := strings.Join(args, " ")
	if strings.Count(joined, "--next") != 3 {
		t.Fatalf("--next count in %v", joined)
	}
	if !strings.Contains(joined, "S0 %{http_code}") || !strings.Contains(joined, "S3 %{http_code}") {
		t.Fatalf("labels missing: %v", joined)
	}
	if strings.Count(joined, "-r 0-7999999") != 3 {
		t.Fatalf("range flag count: %v", joined)
	}
	if !strings.Contains(joined, "-x http://127.0.0.1:34005 http://warm.test/") {
		t.Fatalf("warm proxy target: %v", joined)
	}
	if !strings.Contains(joined, "-x http://127.0.0.1:34005 http://speed.test/") {
		t.Fatalf("speed proxy target: %v", joined)
	}
}

func TestCurlMeasureNodeSuccessAndMedian(t *testing.T) {
	cfg := Defaults()
	rt := testRuntime()
	rt.Runner = &runnerStub{runFn: func(context.Context, string, []string, time.Duration) ([]byte, bool, error) {
		return []byte("S0 200 200000 0.2 0.2 1\n" +
			"S1 200 8000000 1.5 0.5 1\n" +
			"S2 200 8000000 2.5 0.5 0\n" +
			"S3 404 10 0.1 0.1 0\n"), false, nil
	}}
	res := CurlMeasureNode(context.Background(), rt, cfg, 34000, []int{3, 5, 6, 6})
	if !res.OK || res.Median == nil || *res.Median != 64 {
		t.Fatalf("res=%+v median=%v", res, res.Median)
	}
	if res.Retries != 1 || len(res.Samples) != 2 {
		t.Fatalf("samples=%v retries=%d", res.Samples, res.Retries)
	}
}

func TestCurlMeasureNodeKeepsPartialOutputOnTimeout(t *testing.T) {
	cfg := Defaults()
	rt := testRuntime()
	rt.Runner = &runnerStub{runFn: func(context.Context, string, []string, time.Duration) ([]byte, bool, error) {
		return []byte("S1 200 8000000 1.0 0.0 1\n"), true, context.DeadlineExceeded
	}}
	res := CurlMeasureNode(context.Background(), rt, cfg, 34000, []int{3, 5, 6, 6})
	if !res.OK || !res.TimedOut || res.Retries != 2 {
		t.Fatalf("res=%+v", res)
	}
	if res.Median == nil || *res.Median != 64 {
		t.Fatalf("median=%v", res.Median)
	}
}

func TestCurlMeasureNodeAllFailed(t *testing.T) {
	cfg := Defaults()
	rt := testRuntime()
	rt.Runner = &runnerStub{runFn: func(context.Context, string, []string, time.Duration) ([]byte, bool, error) {
		return nil, false, context.DeadlineExceeded
	}}
	res := CurlMeasureNode(context.Background(), rt, cfg, 34000, []int{3, 5, 6, 6})
	if res.OK || res.Median != nil || res.Retries != 0 {
		t.Fatalf("res=%+v", res)
	}
}

func TestMeasureNodeSetsWall(t *testing.T) {
	cfg := Defaults()
	rt := testRuntime()
	rt.Runner = &runnerStub{runFn: func(context.Context, string, []string, time.Duration) ([]byte, bool, error) {
		return []byte("S1 200 8000000 1.0 0.0 1\nS2 200 8000000 1.0 0.0 0\nS3 200 8000000 1.0 0.0 0\n"), false, nil
	}}
	res := MeasureNode(context.Background(), rt, cfg, 34000)
	if !res.OK || res.Wall < 0 {
		t.Fatalf("res=%+v", res)
	}
}
