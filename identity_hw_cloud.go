//go:build linux || darwin || windows

package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const cloudMetadataHTTPTimeout = 1 * time.Second

// URLs de metadata cloud (sobrescribibles en tests vía identity_hw_cloud_test.go).
var (
	gcpMetadataInstanceIDURL = "http://metadata.google.internal/computeMetadata/v1/instance/id"
	awsMetadataTokenURL      = "http://169.254.169.254/latest/api/token"
	awsMetadataInstanceIDURL = "http://169.254.169.254/latest/meta-data/instance-id"
	azureMetadataVMIDURL     = "http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-02-01"
)

// awsIMDSTokenTTLSeconds es el TTL pedido al endpoint de token IMDSv2 (convención AWS).
const awsIMDSTokenTTLSeconds = "21600"

var (
	gcpMetadataHTTPClient   = &http.Client{Timeout: cloudMetadataHTTPTimeout}
	awsMetadataHTTPClient   = &http.Client{Timeout: cloudMetadataHTTPTimeout}
	azureMetadataHTTPClient = &http.Client{Timeout: cloudMetadataHTTPTimeout}
)

const cloudMetadataMaxBodyBytes = 512

// cloudProviderHardwareID consulta metadata GCP, AWS y Azure en orden.
// Devuelve "" si ningún proveedor responde (on-premise); el caller usa machine-id.
func cloudProviderHardwareID(ctx context.Context) string {
	if ctx.Err() != nil {
		return ""
	}
	if id := fetchCloudMetadataID(ctx, gcpMetadataHTTPClient, gcpMetadataInstanceIDURL, map[string]string{
		"Metadata-Flavor": "Google",
	}, "GCP-"); id != "" {
		return id
	}
	if ctx.Err() != nil {
		return ""
	}
	if id := fetchAWSCloudMetadataID(ctx, awsMetadataHTTPClient); id != "" {
		return id
	}
	if ctx.Err() != nil {
		return ""
	}
	return fetchCloudMetadataID(ctx, azureMetadataHTTPClient, azureMetadataVMIDURL, map[string]string{
		"Metadata": "true",
	}, "AZR-")
}

// fetchAWSCloudMetadataID obtiene el instance-id de EC2. Intenta IMDSv2 (token + GET)
// y cae a IMDSv1 (GET sin token) si la cuenta solo permite v2 en el token pero v1 sigue
// habilitado, o si v2 no está disponible (on-premise: fallo rápido).
func fetchAWSCloudMetadataID(ctx context.Context, client *http.Client) string {
	if ctx.Err() != nil || client == nil {
		return ""
	}
	if token := fetchAWSIMDSv2Token(ctx, client); token != "" {
		if raw := fetchAWSInstanceIDRaw(ctx, client, token); raw != "" {
			return cloudHardwareIDFromInstanceRaw("AWS-", raw)
		}
	}
	if ctx.Err() != nil {
		return ""
	}
	if raw := fetchAWSInstanceIDRaw(ctx, client, ""); raw != "" {
		return cloudHardwareIDFromInstanceRaw("AWS-", raw)
	}
	return ""
}

func fetchAWSIMDSv2Token(ctx context.Context, client *http.Client) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, awsMetadataTokenURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", awsIMDSTokenTTLSeconds)
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, cloudMetadataMaxBodyBytes))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(body))
}

func fetchAWSInstanceIDRaw(ctx context.Context, client *http.Client, imdsToken string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, awsMetadataInstanceIDURL, nil)
	if err != nil {
		return ""
	}
	if imdsToken != "" {
		req.Header.Set("X-aws-ec2-metadata-token", imdsToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, cloudMetadataMaxBodyBytes))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(body))
}

func fetchCloudMetadataID(ctx context.Context, client *http.Client, url string, headers map[string]string, prefix string) string {
	if client == nil || strings.TrimSpace(url) == "" {
		return ""
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, cloudMetadataMaxBodyBytes))
	if err != nil {
		return ""
	}
	return cloudHardwareIDFromInstanceRaw(prefix, string(body))
}

func cloudHardwareIDFromInstanceRaw(prefix, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%s%x", prefix, sum[:8])
}
