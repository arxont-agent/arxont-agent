package main

import "testing"

func TestAgentVersionServiceModeError_InteractiveAllowsDev(t *testing.T) {
	t.Setenv("ARXONT_AGENT_VERSION_TEST", "")
	orig := AgentVersion
	AgentVersion = "dev"
	t.Cleanup(func() { AgentVersion = orig })
	if err := agentVersionServiceModeError(true); err != nil {
		t.Fatalf("interactive dev should pass: %v", err)
	}
}

func TestAgentVersionServiceModeError_ServiceRejectsDev(t *testing.T) {
	orig := AgentVersion
	AgentVersion = "dev"
	t.Cleanup(func() { AgentVersion = orig })
	if err := agentVersionServiceModeError(false); err == nil {
		t.Fatal("service mode with dev version must fail")
	}
}

func TestAgentVersionServiceModeError_ServiceAllowsRelease(t *testing.T) {
	orig := AgentVersion
	AgentVersion = "1.0.37"
	t.Cleanup(func() { AgentVersion = orig })
	if err := agentVersionServiceModeError(false); err != nil {
		t.Fatalf("release in service mode should pass: %v", err)
	}
}
