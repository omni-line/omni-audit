package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestGetJSONRetriesTransientFailures(t *testing.T) {
	retryBase = time.Millisecond
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch atomic.AddInt32(&calls, 1) {
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			_, _ = w.Write([]byte(`[{"name":"left-pad"}]`))
		}
	}))
	defer srv.Close()

	var rows []struct{ Name string }
	if err := getJSON(context.Background(), srv.Client(), srv.URL, &rows); err != nil {
		t.Fatalf("getJSON: %v", err)
	}
	if len(rows) != 1 || rows[0].Name != "left-pad" {
		t.Fatalf("rows = %+v", rows)
	}
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Fatalf("calls = %d, want 3", got)
	}
}

func TestGetJSONGivesUp(t *testing.T) {
	retryBase = time.Millisecond
	for _, tc := range []struct {
		name   string
		status int
		calls  int32
	}{
		{"client error is not retried", http.StatusNotFound, 1},
		{"server error stops after the last attempt", http.StatusBadGateway, fetchAttempts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&calls, 1)
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			var rows []struct{ Name string }
			if err := getJSON(context.Background(), srv.Client(), srv.URL, &rows); err == nil {
				t.Fatal("getJSON succeeded, want an error")
			}
			if got := atomic.LoadInt32(&calls); got != tc.calls {
				t.Fatalf("calls = %d, want %d", got, tc.calls)
			}
		})
	}
}
