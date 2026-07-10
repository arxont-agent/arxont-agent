//go:build linux || darwin || windows

package main

import (
	"context"
	"io"
	"net/http"
	"strings"
)

// CloudMetadata describe región y tipo de instancia leídos del IMDS local (sin APIs cloud externas).
type CloudMetadata struct {
	Provider     string `json:"cloud_provider,omitempty"`
	Region       string `json:"cloud_region,omitempty"`
	InstanceType string `json:"instance_type,omitempty"`
}

var (
	gcpMetadataZoneURL        = "http://metadata.google.internal/computeMetadata/v1/instance/zone"
	gcpMetadataMachineTypeURL = "http://metadata.google.internal/computeMetadata/v1/instance/machine-type"
	awsMetadataRegionURL      = "http://169.254.169.254/latest/meta-data/placement/region"
	awsMetadataInstanceTypeURL = "http://169.254.169.254/latest/meta-data/instance-type"
	azureMetadataLocationURL  = "http://169.254.169.254/metadata/instance/compute/location?api-version=2021-02-01"
	azureMetadataVMSizeURL    = "http://169.254.169.254/metadata/instance/compute/vmSize?api-version=2021-02-01"
)

// discoverCloudMetadataForTest sustituye discoverCloudMetadata en tests; nil en producción.
var discoverCloudMetadataForTest func(context.Context) CloudMetadata

func discoverCloudMetadata(ctx context.Context) CloudMetadata {
	if discoverCloudMetadataForTest != nil {
		return discoverCloudMetadataForTest(ctx)
	}
	if ctx.Err() != nil {
		return CloudMetadata{}
	}
	if meta := discoverGCPCloudMetadata(ctx); meta.Provider != "" {
		return meta
	}
	if ctx.Err() != nil {
		return CloudMetadata{}
	}
	if meta := discoverAWSCloudMetadata(ctx); meta.Provider != "" {
		return meta
	}
	if ctx.Err() != nil {
		return CloudMetadata{}
	}
	return discoverAzureCloudMetadata(ctx)
}

func discoverGCPCloudMetadata(ctx context.Context) CloudMetadata {
	headers := map[string]string{"Metadata-Flavor": "Google"}
	zoneRaw := fetchCloudMetadataText(ctx, gcpMetadataHTTPClient, gcpMetadataZoneURL, headers)
	if zoneRaw == "" {
		return CloudMetadata{}
	}
	region := gcpRegionFromZone(zoneRaw)
	machineType := fetchCloudMetadataText(ctx, gcpMetadataHTTPClient, gcpMetadataMachineTypeURL, headers)
	return CloudMetadata{Provider: "gcp", Region: region, InstanceType: gcpInstanceTypeFromMachineType(machineType)}
}

func discoverAWSCloudMetadata(ctx context.Context) CloudMetadata {
	client := awsMetadataHTTPClient
	token := fetchAWSIMDSv2Token(ctx, client)
	region := fetchAWSMetadataText(ctx, client, awsMetadataRegionURL, token)
	instanceType := fetchAWSMetadataText(ctx, client, awsMetadataInstanceTypeURL, token)
	if region == "" && instanceType == "" {
		if token == "" {
			token = fetchAWSIMDSv2Token(ctx, client)
		}
		region = fetchAWSMetadataText(ctx, client, awsMetadataRegionURL, "")
		instanceType = fetchAWSMetadataText(ctx, client, awsMetadataInstanceTypeURL, "")
	}
	if region == "" && instanceType == "" {
		return CloudMetadata{}
	}
	return CloudMetadata{Provider: "aws", Region: region, InstanceType: instanceType}
}

func discoverAzureCloudMetadata(ctx context.Context) CloudMetadata {
	headers := map[string]string{"Metadata": "true"}
	location := fetchCloudMetadataText(ctx, azureMetadataHTTPClient, azureMetadataLocationURL, headers)
	vmSize := fetchCloudMetadataText(ctx, azureMetadataHTTPClient, azureMetadataVMSizeURL, headers)
	if location == "" && vmSize == "" {
		return CloudMetadata{}
	}
	return CloudMetadata{Provider: "azure", Region: strings.ToLower(location), InstanceType: vmSize}
}

func fetchCloudMetadataText(ctx context.Context, client *http.Client, url string, headers map[string]string) string {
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
		return ""
	}
	body, err := readCloudMetadataBody(resp.Body)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(body))
}

func fetchAWSMetadataText(ctx context.Context, client *http.Client, url, imdsToken string) string {
	if client == nil || strings.TrimSpace(url) == "" {
		return ""
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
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
		return ""
	}
	body, err := readCloudMetadataBody(resp.Body)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(body))
}

func gcpRegionFromZone(zone string) string {
	zone = strings.TrimSpace(zone)
	if zone == "" {
		return ""
	}
	if i := strings.LastIndex(zone, "/"); i >= 0 {
		zone = zone[i+1:]
	}
	if len(zone) > 2 && zone[len(zone)-2] == '-' {
		return zone[:len(zone)-2]
	}
	return zone
}

func gcpInstanceTypeFromMachineType(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if i := strings.LastIndex(raw, "/"); i >= 0 {
		return raw[i+1:]
	}
	return raw
}

func applyCloudMetadataToSnapshot(snap *Snapshot, meta CloudMetadata) {
	if snap == nil {
		return
	}
	snap.CloudProvider = strings.TrimSpace(meta.Provider)
	snap.CloudRegion = strings.TrimSpace(meta.Region)
	snap.InstanceType = strings.TrimSpace(meta.InstanceType)
}

func readCloudMetadataBody(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, cloudMetadataMaxBodyBytes))
}
