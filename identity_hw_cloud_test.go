//go:build linux || darwin

package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCloudProviderHardwareID_GCP(t *testing.T) {
	const instanceID = "1234567890123456789"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			http.Error(w, "missing flavor", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(instanceID))
	}))
	defer srv.Close()

	restore := overrideCloudMetadataURLs(t, srv.URL, "", "")
	defer restore()

	got := cloudProviderHardwareID(context.Background())
	want := cloudHardwareIDFromInstanceRaw("GCP-", instanceID)
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if !strings.HasPrefix(got, "GCP-") {
		t.Fatalf("expected GCP- prefix, got %q", got)
	}
	if len(got) != len("GCP-")+16 {
		t.Fatalf("unexpected length %d for %q", len(got), got)
	}
}

func TestCloudProviderHardwareID_AWS(t *testing.T) {
	const instanceID = "i-0abcdef1234567890"
	srv := newAWSMetadataTestServer(t, awsMetadataHandlers{
		instanceID: instanceID,
		requireV2:  true,
	})
	defer srv.Close()

	restore := overrideCloudMetadataURLs(t, "", srv.URL, "")
	defer restore()

	got := cloudProviderHardwareID(context.Background())
	want := cloudHardwareIDFromInstanceRaw("AWS-", instanceID)
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if !strings.HasPrefix(got, "AWS-") {
		t.Fatalf("expected AWS- prefix, got %q", got)
	}
}

func TestCloudProviderHardwareID_AWS_IMDSv2Only(t *testing.T) {
	const instanceID = "i-0imdsv2only000001"
	srv := newAWSMetadataTestServer(t, awsMetadataHandlers{
		instanceID: instanceID,
		requireV2:  true,
		v1Forbidden: true,
	})
	defer srv.Close()

	restore := overrideCloudMetadataURLs(t, "", srv.URL, "")
	defer restore()

	got := cloudProviderHardwareID(context.Background())
	want := cloudHardwareIDFromInstanceRaw("AWS-", instanceID)
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestCloudProviderHardwareID_AWS_IMDSv1Fallback(t *testing.T) {
	const instanceID = "i-0legacyimdsv10001"
	srv := newAWSMetadataTestServer(t, awsMetadataHandlers{
		instanceID: instanceID,
		tokenFails: true,
	})
	defer srv.Close()

	restore := overrideCloudMetadataURLs(t, "", srv.URL, "")
	defer restore()

	got := cloudProviderHardwareID(context.Background())
	want := cloudHardwareIDFromInstanceRaw("AWS-", instanceID)
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestCloudProviderHardwareID_Azure(t *testing.T) {
	const vmID = "0efd260b-8978-4d92-8d84-1c7c8ee11c68"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata") != "true" {
			http.Error(w, "missing metadata header", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(vmID))
	}))
	defer srv.Close()

	restore := overrideCloudMetadataURLs(t, "", "", srv.URL)
	defer restore()

	got := cloudProviderHardwareID(context.Background())
	want := cloudHardwareIDFromInstanceRaw("AZR-", vmID)
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if !strings.HasPrefix(got, "AZR-") {
		t.Fatalf("expected AZR- prefix, got %q", got)
	}
}

func TestCloudProviderHardwareID_NoneAvailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusInternalServerError)
	}))
	defer srv.Close()

	restore := overrideCloudMetadataURLs(t, srv.URL, srv.URL, srv.URL)
	defer restore()

	if got := cloudProviderHardwareID(context.Background()); got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}

func TestCloudProviderHardwareID_Timeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(5 * time.Second):
			_, _ = w.Write([]byte("late"))
		}
	}))
	defer srv.Close()

	restore := overrideCloudMetadataURLs(t, srv.URL, "", "")
	defer restore()

	start := time.Now()
	got := cloudProviderHardwareID(context.Background())
	elapsed := time.Since(start)
	if got != "" {
		t.Fatalf("expected empty on timeout, got %q", got)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("cloud metadata probe took too long: %s", elapsed)
	}
}

func TestCloudProviderHardwareID_EmptyBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	restore := overrideCloudMetadataURLs(t, srv.URL, "", "")
	defer restore()

	if got := cloudProviderHardwareID(context.Background()); got != "" {
		t.Fatalf("expected empty on empty body, got %q", got)
	}
}

func overrideCloudMetadataURLs(t *testing.T, gcp, aws, azure string) func() {
	t.Helper()
	disabled := "http://127.0.0.1:1/"
	if gcp == "" {
		gcp = disabled
	}
	if aws == "" {
		aws = disabled
	}
	if azure == "" {
		azure = disabled
	}
	oldGCP, oldAWSToken, oldAWSInstance, oldAzure := gcpMetadataInstanceIDURL, awsMetadataTokenURL, awsMetadataInstanceIDURL, azureMetadataVMIDURL
	gcpMetadataInstanceIDURL = gcp
	setAWSMetadataURLs(aws)
	azureMetadataVMIDURL = azure
	return func() {
		gcpMetadataInstanceIDURL = oldGCP
		awsMetadataTokenURL = oldAWSToken
		awsMetadataInstanceIDURL = oldAWSInstance
		azureMetadataVMIDURL = oldAzure
	}
}

func setAWSMetadataURLs(base string) {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	awsMetadataTokenURL = base + "/latest/api/token"
	awsMetadataInstanceIDURL = base + "/latest/meta-data/instance-id"
}

type awsMetadataHandlers struct {
	instanceID  string
	requireV2   bool
	v1Forbidden bool
	tokenFails  bool
}

func newAWSMetadataTestServer(t *testing.T, cfg awsMetadataHandlers) *httptest.Server {
	t.Helper()
	const tokenValue = "test-imds-token"
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/latest/api/token"):
			if cfg.tokenFails {
				http.Error(w, "token disabled", http.StatusForbidden)
				return
			}
			if r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
				http.Error(w, "missing ttl", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(tokenValue))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/latest/meta-data/instance-id"):
			if cfg.v1Forbidden && r.Header.Get("X-aws-ec2-metadata-token") == "" {
				http.Error(w, "IMDSv2 required", http.StatusUnauthorized)
				return
			}
			if cfg.requireV2 && r.Header.Get("X-aws-ec2-metadata-token") != tokenValue {
				http.Error(w, "missing token", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(cfg.instanceID))
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestCloudHardwareIDFromInstanceRaw_deterministic(t *testing.T) {
	raw := "test-instance"
	sum := sha256.Sum256([]byte(raw))
	want := fmt.Sprintf("GCP-%x", sum[:8])
	if got := cloudHardwareIDFromInstanceRaw("GCP-", raw); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
