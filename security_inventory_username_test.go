package main

import (
	"encoding/json"
	"testing"
)

func TestProcessInventoryItem_JSONUsernameOmitempty(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(ProcessInventoryItem{
		Name:           "nginx",
		ExecutablePath: "/usr/sbin/nginx",
		ExecutableHash: "abc",
		UID:            33,
		Username:       "www-data",
	})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["username"] != "www-data" {
		t.Fatalf("username=%v want www-data", m["username"])
	}
	if m["uid"] != float64(33) {
		t.Fatalf("uid=%v want 33", m["uid"])
	}

	empty, err := json.Marshal(ProcessInventoryItem{
		Name:           "x",
		ExecutablePath: "/bin/x",
		ExecutableHash: "def",
	})
	if err != nil {
		t.Fatal(err)
	}
	var m2 map[string]any
	if err := json.Unmarshal(empty, &m2); err != nil {
		t.Fatal(err)
	}
	if _, ok := m2["username"]; ok {
		t.Fatalf("username should be omitted when empty, got %v", m2["username"])
	}
}
