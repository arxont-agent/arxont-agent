// Detección informativa de virtualización (fase 3 topología físico↔VM).
// No altera el cálculo energético; alimenta hosts.detected_virtualization en el backend.
package main

import "strings"

const (
	// VirtNone indica que no se pudo determinar el entorno.
	VirtNone = "none"
	// VirtBareMetal indica host físico o guest sin hipervisor detectable.
	VirtBareMetal = "bare-metal"
)

// detectVirtualization devuelve un identificador estable del hipervisor o bare-metal.
// En Linux combina systemd-detect-virt y heurísticas DMI; en otras plataformas "none".
func detectVirtualization() string {
	return normalizeVirtualizationLabel(detectVirtualizationPlatform())
}

func normalizeVirtualizationLabel(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	switch s {
	case "", VirtNone:
		return VirtNone
	case VirtBareMetal, "baremetal", "physical":
		return VirtBareMetal
	case "oracle":
		return "virtualbox"
	case "hyperv", "hyper-v":
		return "microsoft"
	case "amazon", "amazon-ec2", "ec2":
		return "amazon-ec2"
	case "google", "gce", "google-compute-engine":
		return "google-compute-engine"
	default:
		if len(s) > 64 {
			s = s[:64]
		}
		return s
	}
}

func mapSystemdDetectVirt(out string) string {
	switch strings.ToLower(strings.TrimSpace(out)) {
	case "", "none":
		return VirtBareMetal
	case "kvm":
		return "kvm"
	case "qemu":
		return "qemu"
	case "vmware":
		return "vmware"
	case "microsoft":
		return "microsoft"
	case "xen":
		return "xen"
	case "oracle":
		return "virtualbox"
	case "parallels":
		return "parallels"
	case "bhyve":
		return "bhyve"
	case "podman", "container", "lxc", "openvz", "docker", "wsl":
		return out
	default:
		return out
	}
}

func classifyDMIVirtualization(vendor, product string) string {
	v := strings.ToLower(strings.TrimSpace(vendor))
	p := strings.ToLower(strings.TrimSpace(product))
	combined := v + " " + p
	switch {
	case strings.Contains(combined, "vmware"):
		return "vmware"
	case strings.Contains(combined, "qemu") || strings.Contains(combined, "kvm"):
		return "qemu"
	case strings.Contains(combined, "virtualbox") || strings.Contains(v, "innotek"):
		return "virtualbox"
	case strings.Contains(combined, "xen"):
		return "xen"
	case strings.Contains(v, "microsoft") && (strings.Contains(p, "virtual") || strings.Contains(combined, "hyper-v")):
		return "microsoft"
	case strings.Contains(combined, "amazon ec2"):
		return "amazon-ec2"
	case strings.Contains(combined, "google") && strings.Contains(combined, "compute"):
		return "google-compute-engine"
	case strings.Contains(p, "virtual machine") || strings.Contains(p, "virtual platform"):
		return "microsoft"
	case strings.Contains(combined, "bochs"):
		return "qemu"
	case strings.Contains(combined, "parallels"):
		return "parallels"
	default:
		return ""
	}
}
