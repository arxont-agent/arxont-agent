// security_inventory.go — Worker de inventario estructural (Capa 1) cada 10 minutos.
package main

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v3/process"
)

const (
	securityInventoryInterval = 10 * time.Minute
	// maxInventoryProcesses acota el inventario estructural enviado al backend (doble defensa con validación HTTP).
	maxInventoryProcesses = 500
	maxPendingInventories = 5
)

var (
	pendingInventoryMu sync.Mutex
	pendingInventories []AgentSecurityInventoryPayload
)

// securityInventoryDeps agrupa dependencias del worker (equivalente a cfg + cliente HTTP del prompt).
type securityInventoryDeps struct {
	ingestURL  string
	tokenMgr   *agentTokenManager
	hardwareID string
}

// startSecurityInventoryWorker lanza el ticker de inventario en una goroutine aislada.
func startSecurityInventoryWorker(ctx context.Context, ingestURL string, tokenMgr *agentTokenManager, hardwareID string) {
	deps := securityInventoryDeps{
		ingestURL:  ingestURL,
		tokenMgr:   tokenMgr,
		hardwareID: strings.TrimSpace(hardwareID),
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				logError("inventory", "panic recuperado en worker de inventario", map[string]any{
					"panic": fmt.Sprintf("%v", r),
				})
			}
		}()
		ticker := time.NewTicker(securityInventoryInterval)
		defer ticker.Stop()
		runSecurityInventoryOnce(ctx, deps)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runSecurityInventoryOnce(ctx, deps)
			}
		}
	}()
}

func runSecurityInventoryOnce(ctx context.Context, deps securityInventoryDeps) {
	if deps.hardwareID == "" || deps.tokenMgr == nil {
		return
	}
	items := collectProcessInventoryItems(ctx)
	for _, e := range TakeEphemeralProcessesForInventory() {
		items = mergeInventoryItem(items, ephemeralToInventoryItem(e))
	}
	whitelist := refreshPackageWhitelist(ctx)
	items, filteredCount := filterPackageManagedItems(items, whitelist)
	if filteredCount > 0 {
		logDebug("security_inventory", "procesos filtrados por whitelist dpkg/rpm", map[string]any{
			"filtered_count":  filteredCount,
			"whitelist_size":  len(whitelist),
			"remaining_items": len(items),
		})
	}
	items = truncateInventoryItems(items, maxInventoryProcesses)
	if len(items) == 0 {
		logDebug("security_inventory", "inventario omitido: sin procesos válidos", nil)
		return
	}
	payload := AgentSecurityInventoryPayload{
		HardwareID: deps.hardwareID,
		CapturedAt: time.Now().UTC().Format(time.RFC3339),
		Processes:  items,
	}
	invCtx, cancel := context.WithTimeout(ctx, securityHeartbeatHTTPTimeout+2*time.Second)
	defer cancel()
	apiKey := deps.tokenMgr.currentToken()
	statusCode, err := sendSecurityInventory(invCtx, deps.ingestURL, apiKey, payload)
	if err != nil && statusCode == http.StatusUnauthorized {
		if ok, refreshErr := maybeRefreshAgentToken(invCtx, deps.ingestURL, deps.tokenMgr, deps.hardwareID); refreshErr != nil {
			logWarn("auth_refresh", "refresh token falló tras 401 en inventario", map[string]any{"error": refreshErr.Error()})
		} else if ok {
			_, err = sendSecurityInventory(invCtx, deps.ingestURL, deps.tokenMgr.currentToken(), payload)
		}
	}
	if err != nil {
		enqueuePendingInventory(payload)
		logWarn("security_inventory", "envío de inventario falló; encolado para reintento tras reconexión", map[string]any{
			"error": err.Error(), "process_count": len(items),
		})
		return
	}
	logInfo("security_inventory", "inventario de seguridad enviado", map[string]any{
		"process_count": len(items),
	})
}

func collectProcessInventoryItems(ctx context.Context) []ProcessInventoryItem {
	scanCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	procs, err := process.ProcessesWithContext(scanCtx)
	if err != nil {
		logWarn("security_inventory", "barrido de procesos falló", map[string]any{"error": err.Error()})
		return nil
	}

	seen := make(map[string]struct{})
	out := make([]ProcessInventoryItem, 0, len(procs))
	for _, proc := range procs {
		if scanCtx.Err() != nil {
			break
		}
		item, ok := processToInventoryItem(scanCtx, proc)
		if !ok {
			continue
		}
		key := item.ExecutablePath + "|" + item.ExecutableHash
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, item)
	}
	return out
}

// truncateInventoryItems ordena por nombre (estable) y trunca al máximo permitido por el backend.
func truncateInventoryItems(items []ProcessInventoryItem, limit int) []ProcessInventoryItem {
	if limit <= 0 || len(items) <= limit {
		return items
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Name < items[j].Name
	})
	return items[:limit]
}

const maxInventoryExecutablePathLen = 4096

// sanitizeInventoryExecutablePath elimina null bytes y aplica el tope de longitud
// antes de persistir rutas tomadas de ExeWithContext.
func sanitizeInventoryExecutablePath(rawPath, processName string, pid int32) (string, bool) {
	path := strings.ReplaceAll(rawPath, "\x00", "")
	path = strings.TrimSpace(path)
	if path == "" {
		logWarn("inventory", "path vacío tras sanitizar null bytes", map[string]any{"pid": pid})
		return "", false
	}
	if len(path) > maxInventoryExecutablePathLen {
		logWarn("inventory", "path demasiado largo, descartado", map[string]any{
			"process":  processName,
			"path_len": len(path),
		})
		return "", false
	}
	return path, true
}

func processToInventoryItem(ctx context.Context, proc *process.Process) (ProcessInventoryItem, bool) {
	if proc == nil {
		return ProcessInventoryItem{}, false
	}
	procCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()

	name, _ := proc.NameWithContext(procCtx)
	name = strings.TrimSpace(name)

	path := ""
	if exe, err := proc.ExeWithContext(procCtx); err == nil {
		sanitized, ok := sanitizeInventoryExecutablePath(exe, name, proc.Pid)
		if !ok {
			return ProcessInventoryItem{}, false
		}
		path = sanitized
	}

	// Clasificar ANTES de descartar por path vacío —
	// kernel_thread tiene path vacío por definición.
	kind := ClassifyProcess(name, path, currentOSFamily())

	// Descartar kernel threads antes de hashear — no tienen exe en disco.
	if kind == ProcessKindKernelThread {
		return ProcessInventoryItem{}, false
	}

	if path == "" || name == "" {
		return ProcessInventoryItem{}, false
	}
	if name == "" {
		name = filepath.Base(path)
	}
	if name == "" {
		return ProcessInventoryItem{}, false
	}

	ppid, uid, username := lookupProcessOwner(procCtx, proc)

	exHash, shaHash := inventoryHashes(path)
	return ProcessInventoryItem{
		Name:           name,
		ExecutablePath: path,
		ExecutableHash: exHash,
		Sha256Hash:     shaHash,
		ProcessKind:    kind,
		PPID:           ppid,
		UID:            uid,
		Username:       username,
	}, true
}

// lookupProcessOwner lee PPID, UID y nombre de usuario del SO para trazabilidad NIS2.
// Los errores se ignoran: 0 / "" indican dato no disponible (p. ej. proceso ya terminado).
func lookupProcessOwner(procCtx context.Context, proc *process.Process) (ppid, uid int32, username string) {
	if proc == nil {
		return 0, 0, ""
	}
	ppid, _ = proc.PpidWithContext(procCtx)
	if uids, err := proc.UidsWithContext(procCtx); err == nil && len(uids) > 0 {
		uid = uids[0]
	}
	if user, err := proc.UsernameWithContext(procCtx); err == nil {
		username = strings.TrimSpace(user)
	}
	return ppid, uid, username
}

// lookupProcessOwnerByPID es el mismo contrato que lookupProcessOwner para procesos efímeros (Capa 2).
func lookupProcessOwnerByPID(parentCtx context.Context, pid int32) (ppid, uid int32, username string) {
	if pid <= 0 {
		return 0, 0, ""
	}
	procCtx, cancel := context.WithTimeout(parentCtx, 120*time.Millisecond)
	defer cancel()
	proc, err := process.NewProcess(pid)
	if err != nil {
		return 0, 0, ""
	}
	return lookupProcessOwner(procCtx, proc)
}

func mergeInventoryItem(items []ProcessInventoryItem, item ProcessInventoryItem) []ProcessInventoryItem {
	if !inventoryItemValid(item) {
		return items
	}
	key := item.ExecutablePath + "|" + item.ExecutableHash
	for _, existing := range items {
		if existing.ExecutablePath+"|"+existing.ExecutableHash == key {
			return items
		}
	}
	return append(items, item)
}

func enqueuePendingInventory(payload AgentSecurityInventoryPayload) {
	pendingInventoryMu.Lock()
	defer pendingInventoryMu.Unlock()
	if len(pendingInventories) >= maxPendingInventories {
		pendingInventories = pendingInventories[1:]
	}
	pendingInventories = append(pendingInventories, payload)
}

// flushPendingInventories reenvía inventarios fallidos cuando la ingesta vuelve a estar operativa.
func flushPendingInventories(ctx context.Context, ingestURL string, tokenMgr *agentTokenManager, hardwareID string) {
	pendingInventoryMu.Lock()
	queue := append([]AgentSecurityInventoryPayload(nil), pendingInventories...)
	pendingInventories = nil
	pendingInventoryMu.Unlock()

	for _, payload := range queue {
		if strings.TrimSpace(payload.HardwareID) == "" {
			payload.HardwareID = hardwareID
		}
		invCtx, cancel := context.WithTimeout(ctx, securityHeartbeatHTTPTimeout+2*time.Second)
		_, err := sendSecurityInventory(invCtx, ingestURL, tokenMgr.currentToken(), payload)
		cancel()
		if err != nil {
			enqueuePendingInventory(payload)
			logWarn("security_inventory", "reintento de inventario pendiente falló", map[string]any{"error": err.Error()})
			return
		}
		logInfo("security_inventory", "inventario pendiente enviado tras reconexión", map[string]any{
			"process_count": len(payload.Processes),
		})
	}
}

func inventoryItemValid(item ProcessInventoryItem) bool {
	return strings.TrimSpace(item.Name) != "" &&
		strings.TrimSpace(item.ExecutablePath) != "" &&
		item.ExecutablePath != "[unknown]"
}
