//go:build ignore
// SPDX-License-Identifier: GPL-2.0
// cpu_tracker.c
//
// Programa eBPF para atribuir tiempo de CPU por PID usando tracepoints estables.
// El dato temporal por proceso es un insumo directo para repartir Watts totales
// y construir un Carbon Risk Score (CRS) trazable por workload.
// Dependencias clave: vmlinux.h (BTF del kernel) y bpf_helpers.h.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u32);
	__type(value, __u64);
} cpu_time_ns SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, __u32);
	__type(value, __u64);
} running_since_ns SEC(".maps");

SEC("tracepoint/sched/sched_switch")
int track_sched_switch(struct trace_event_raw_sched_switch *ctx)
{
	__u64 now_ns = bpf_ktime_get_ns();
	__u32 prev_pid = (__u32)ctx->prev_pid;
	__u32 next_pid = (__u32)ctx->next_pid;
	__u64 *start_ns;

	// Al salir de CPU, acumular tiempo en mapa por PID.
	if (prev_pid != 0) {
		start_ns = bpf_map_lookup_elem(&running_since_ns, &prev_pid);
		if (start_ns && now_ns > *start_ns) {
			__u64 delta_ns = now_ns - *start_ns;
			__u64 *acc_ns = bpf_map_lookup_elem(&cpu_time_ns, &prev_pid);
			if (acc_ns) {
				__sync_fetch_and_add(acc_ns, delta_ns);
			} else {
				bpf_map_update_elem(&cpu_time_ns, &prev_pid, &delta_ns, BPF_ANY);
			}
		}
	}

	// Al entrar a CPU, marcar inicio de ejecución del proceso entrante.
	if (next_pid != 0) {
		bpf_map_update_elem(&running_since_ns, &next_pid, &now_ns, BPF_ANY);
	}

	return 0;
}

/*
 * Limpieza explícita al terminar un hilo/proceso: las claves coinciden con
 * prev_pid/next_pid de sched_switch (pid del task en el kernel).
 */
SEC("tracepoint/sched/sched_process_exit")
int track_sched_process_exit(void *ctx)
{
	(void)ctx;
	__u32 pid = (__u32)(bpf_get_current_pid_tgid() & 0xFFFFFFFFULL);

	bpf_map_delete_elem(&running_since_ns, &pid);
	bpf_map_delete_elem(&cpu_time_ns, &pid);
	return 0;
}
