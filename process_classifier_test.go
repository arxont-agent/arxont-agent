package main

import "testing"

func TestClassifyProcess_kernelThread(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, exePath, osFamily string
	}{
		{"any", "", "linux"},
		{"kworker/1:1-events_freezable_pwr_ef", "/some/path", "linux"},
		{"kworker/2:0", "/some/path", "linux"},
		{"kworker/1:2-xfs-reclaim/dm-0", "/some/path", "linux"},
		{"ksoftirqd/0", "/some/path", "linux"},
		{"[migration/0]", "", "linux"},
		{"[kthreadd]", "", "linux"},
		{"kworker/1:0-cgroup_destroy", "ephemeral:pid:12345", "linux"},
		{"kworker/u4:0", "", "linux"},
	}
	for _, tc := range cases {
		got := ClassifyProcess(tc.name, tc.exePath, tc.osFamily)
		if got != ProcessKindKernelThread {
			t.Errorf("ClassifyProcess(%q, %q, %q) = %q, want kernel_thread",
				tc.name, tc.exePath, tc.osFamily, got)
		}
	}
}

func TestClassifyProcess_systemDaemon(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, exePath, osFamily string
	}{
		{"systemd", "/usr/lib/systemd/systemd", "linux"},
		{"sshd", "/usr/sbin/sshd", "linux"},
		{"svchost.exe", `C:\Windows\System32\svchost.exe`, "windows"},
		{"cfprefsd", "/System/Library/CoreServices/cfprefsd", "darwin"},
	}
	for _, tc := range cases {
		got := ClassifyProcess(tc.name, tc.exePath, tc.osFamily)
		if got != ProcessKindSystemDaemon {
			t.Errorf("ClassifyProcess(%q, %q, %q) = %q, want system_daemon",
				tc.name, tc.exePath, tc.osFamily, got)
		}
	}
}

func TestClassifyProcess_containerRuntime(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, exePath string
	}{
		{"containerd", "/usr/bin/containerd"},
		{"dockerd", "/usr/bin/dockerd"},
		{"runc", "/usr/bin/runc"},
	}
	for _, tc := range cases {
		got := ClassifyProcess(tc.name, tc.exePath, "linux")
		if got != ProcessKindContainerRuntime {
			t.Errorf("ClassifyProcess(%q, %q) = %q, want container_runtime",
				tc.name, tc.exePath, got)
		}
	}
}

func TestClassifyProcess_userProcess(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, exePath, osFamily string
	}{
		{"java", "/usr/bin/java", "linux"},
		{"server", "/opt/app/server", "linux"},
		{"malware", "/tmp/malware", "linux"},
		{"app.exe", `C:\Users\user\AppData\Local\app.exe`, "windows"},
	}
	for _, tc := range cases {
		got := ClassifyProcess(tc.name, tc.exePath, tc.osFamily)
		if got != ProcessKindUserProcess {
			t.Errorf("ClassifyProcess(%q, %q, %q) = %q, want user_process",
				tc.name, tc.exePath, tc.osFamily, got)
		}
	}
}

func TestClassifyProcess_ephemeralPIDUserProcess(t *testing.T) {
	t.Parallel()
	// Path ficticio sin nombre kernel → user_process conservador (regla ephemeral:pid)
	got := ClassifyProcess("systemd-timesyncd", "ephemeral:pid:999", "linux")
	if got != ProcessKindUserProcess {
		t.Errorf("ClassifyProcess(systemd-timesyncd, ephemeral:pid:999) = %q, want user_process", got)
	}
}

func TestClassifyProcess_suspiciousPath(t *testing.T) {
	t.Parallel()
	paths := []string{"/tmp/backdoor", "/dev/shm/evil"}
	for _, path := range paths {
		got := ClassifyProcess("evil", path, "linux")
		if got != ProcessKindUserProcess {
			t.Errorf("ClassifyProcess(evil, %q) = %q, want user_process (sospecha es del backend)", path, got)
		}
	}
}
