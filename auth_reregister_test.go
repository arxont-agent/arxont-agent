package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestShouldRetryIngestHTTPSkips429(t *testing.T) {
	if shouldRetryIngestHTTP(http.StatusTooManyRequests, nil) {
		t.Fatal("429 must not be retried on ingest")
	}
	if !shouldRetryIngestHTTP(http.StatusServiceUnavailable, nil) {
		t.Fatal("503 should still be retried on ingest")
	}
}

func TestRunCollectionCycle_401ReregisterObtainsPrimary(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARXONT_ENV_FILE", dir+"/env")
	if err := os.WriteFile(dir+"/env", []byte("ARXONT_TOKEN=enroll-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	const primaryKey = "ARX-PRIMARY-TEST-KEY-000000000001"
	var ingestHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"org_api_key":%q,"host_id":42,"registered":true}`, primaryKey)
		default:
			n := ingestHits.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `{"status":"ok","inserted":true}`)
		}
	}))
	defer srv.Close()

	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	if err := saveAgentRegistrationState("hw-rereg", 1); err != nil {
		t.Fatal(err)
	}

	col := &stubCollector{snap: Snapshot{HardwareID: "hw-rereg", CapturedAt: time.Now().UTC()}}
	buf := newBufferForTest(t)
	tokenMgr := newAgentTokenManager("enroll-token")
	registered := true
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	result := runCollectionCycle(ctx, col, buf, srv.URL+"/api/v1/agent/ingest", tokenMgr, "hw-rereg", CloudMetadata{}, VirtNone, &registered, 100*time.Millisecond, nil)
	if !result.IngestAccepted {
		t.Fatalf("expected ingest accepted after re-register, result=%+v ingestHits=%d token=%s", result, ingestHits.Load(), maskAPIKey(tokenMgr.currentToken()))
	}
	if tokenMgr.currentToken() != primaryKey {
		t.Fatalf("token=%q want primary", tokenMgr.currentToken())
	}
	if ingestHits.Load() < 2 {
		t.Fatalf("expected ingest 401 then OK, hits=%d", ingestHits.Load())
	}
}

func TestTryReregisterForPrimaryToken_register401PreservesRegistrationState(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARXONT_ENV_FILE", dir+"/env")
	if err := os.WriteFile(dir+"/env", []byte("ARXONT_TOKEN=rotated-enrollment\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/register") {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, `{"error":"enrollment key invalid or rotated"}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	const hwID = "hw-rotated-enroll"
	if err := saveAgentRegistrationState(hwID, 99); err != nil {
		t.Fatal(err)
	}

	tokenMgr := newAgentTokenManager("rotated-enrollment")
	registered := true
	ok, err := tryReregisterForPrimaryToken(
		context.Background(),
		srv.URL+"/api/v1/agent/ingest",
		tokenMgr,
		hwID,
		&registered,
		Snapshot{HardwareID: hwID, CapturedAt: time.Now().UTC()},
	)
	if ok || err == nil {
		t.Fatalf("expected re-register failure on 401, ok=%v err=%v", ok, err)
	}
	st, found := loadAgentRegistrationState(hwID)
	if !found {
		t.Fatal("registration.json must be preserved when re-register fails with 401")
	}
	if st.HostID != 99 {
		t.Fatalf("host_id=%d want 99 preserved", st.HostID)
	}
	if !registered {
		t.Fatal("registered flag must stay true when re-register fails")
	}
	if tokenMgr.currentToken() != "rotated-enrollment" {
		t.Fatalf("token must not change on failed re-register, got %q", tokenMgr.currentToken())
	}
}

func TestRunCollectionCycle_401ReregisterFailsPreservesState(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ARXONT_ENV_FILE", dir+"/env")
	if err := os.WriteFile(dir+"/env", []byte("ARXONT_TOKEN=stale-enrollment\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/register"):
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprint(w, `{"error":"enrollment rotated"}`)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	prev := httpClient
	httpClient = srv.Client()
	httpClient.Timeout = 5 * time.Second
	defer func() { httpClient = prev }()

	const hwID = "hw-cycle-401"
	if err := saveAgentRegistrationState(hwID, 7); err != nil {
		t.Fatal(err)
	}

	col := &stubCollector{snap: Snapshot{HardwareID: hwID, CapturedAt: time.Now().UTC()}}
	buf := newBufferForTest(t)
	tokenMgr := newAgentTokenManager("stale-enrollment")
	registered := true
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result := runCollectionCycle(ctx, col, buf, srv.URL+"/api/v1/agent/ingest", tokenMgr, hwID, CloudMetadata{}, VirtNone, &registered, 100*time.Millisecond, nil)
	if result.IngestAccepted {
		t.Fatal("ingest must not succeed with rotated enrollment")
	}
	if _, found := loadAgentRegistrationState(hwID); !found {
		t.Fatal("registration.json must survive failed re-register cycle")
	}
	if !registered {
		t.Fatal("registered must remain true after failed re-register cycle")
	}
}
