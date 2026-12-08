package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tsyrenov1987/farvater-core/kilvater"
)

// The metrics endpoint serves the counters and the three memory profiles, and
// nothing else of pprof.
func TestMetricsHandlerPaths(t *testing.T) {
	h := metricsHandler(kilvater.NewMetrics(nil))
	for path, want := range map[string]int{
		"/metrics":               http.StatusOK,
		"/debug/pprof/heap":      http.StatusOK,
		"/debug/pprof/allocs":    http.StatusOK,
		"/debug/pprof/goroutine": http.StatusOK,
		"/debug/pprof/cmdline":   http.StatusNotFound,
		"/debug/pprof/profile":   http.StatusNotFound,
		"/debug/pprof/":          http.StatusNotFound,
		"/":                      http.StatusNotFound,
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, want)
		}
	}
}
