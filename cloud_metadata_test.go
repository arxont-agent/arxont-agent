//go:build linux || darwin

package main

import (
	"context"
	"testing"
)

func TestGCPRegionFromZone(t *testing.T) {
	if got := gcpRegionFromZone("projects/p/zones/europe-west1-b"); got != "europe-west1" {
		t.Fatalf("got %q", got)
	}
}

func TestGCPInstanceTypeFromMachineType(t *testing.T) {
	if got := gcpInstanceTypeFromMachineType("projects/p/machineTypes/n2-standard-4"); got != "n2-standard-4" {
		t.Fatalf("got %q", got)
	}
}

func TestDiscoverCloudMetadataForTestHook(t *testing.T) {
	old := discoverCloudMetadataForTest
	discoverCloudMetadataForTest = func(context.Context) CloudMetadata {
		return CloudMetadata{Provider: "aws", Region: "eu-west-1", InstanceType: "t3.micro"}
	}
	t.Cleanup(func() { discoverCloudMetadataForTest = old })
	meta := discoverCloudMetadata(context.Background())
	if meta.Provider != "aws" || meta.Region != "eu-west-1" {
		t.Fatalf("meta=%+v", meta)
	}
	snap := Snapshot{}
	applyCloudMetadataToSnapshot(&snap, meta)
	if snap.CloudProvider != "aws" || snap.InstanceType != "t3.micro" {
		t.Fatalf("snap=%+v", snap)
	}
}
