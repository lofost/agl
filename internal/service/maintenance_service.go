// internal/service/maintenance_service.go
package service

import (
	"agl/config"
	"agl/internal/armor"
	"agl/internal/maintenance"
	"agl/internal/sys"
	"fmt"
	"strings"
	"time"
)

// SyncAutoUpdateUnits reconciles systemd units of server auto-update
// (agld_autoupdate.service / agld_autoupdate.timer) with the config declaration.
//
// PURPOSE: Bridge between TUI and the maintenance protocol per layering doctrine:
// TUI writes only the declaration (config.Update); unit reconciliation
// happens here, never in the presentation layer.
//
// CONTRACT: enabled=true  → write units, daemon-reload, enable+start timer;
//
//	enabled=false → disable+stop timer, remove units, daemon-reload.
//	Idempotent: identical unit files are not rewritten.
//
// SIDE-EFFECTS: Writes/removes /etc/systemd/system/agld_autoupdate.{service,timer};
// invokes systemctl via sys.RunTimeout.
func SyncAutoUpdateUnits(enabled bool) error {
	return maintenance.EnsureAutoUpdateUnits(enabled)
}

// SyncAnalyticsRebuild приводит факт к декларации загрузки истории.
// CONTRACT: если analytics_auto_rebuild включён, фаза загрузки истории
// обязана выполниться немедленно — перезапускаем watcher.
// При выключении ничего не делаем: декларация применится на следующем старте.
//
// Почему рестарт, а не живой reload:
//   - живой reload удваивает счётчики профилей (Store.Clear не трогает менеджер);
//   - рестарт бесшовен по данным: rebuild читает весь файл, включая окно рестарта.
func SyncAnalyticsRebuild() error {
	// v9.1.1 (W7): вотчер жив только при включённом сервере (D3).
	// Сервер выключен → рестартовать нечего и незачем: режим применится
	// при следующем рождении юнита. Отсутствие юнита — не ошибка сохранения.
	if !config.C.WebServerEnabled {
		return nil
	}
	// Рождение до касания: ensure (файл + daemon-reload + start) — единственный
	// владелец сходимости юнита. Голый restart по нерождённому юниту давал exit 5
	// на первом запуске и красную ошибку сохранения в TUI.
	armor.SyncWatcherUnit()
	// Рестарт применяет режим rebuild к живому юниту: живой reload удваивает
	// счётчики профилей, рестарт бесшовен по данным (rebuild читает весь лог).
	res := sys.RunTimeout(15*time.Second, "systemctl", "restart", "agld_watcher.service")
	if res.Err != nil {
		return fmt.Errorf("systemctl restart agld_watcher: %v: %s",
			res.Err, strings.TrimSpace(res.Stderr))
	}
	sys.LogAction("ANALYTICS", "REBUILD_SYNC", "INFO",
		fmt.Sprintf("Watcher restarted to apply analytics mode declaration (rebuild=%v)",
			config.C.AnalyticsAutoRebuild))
	return nil
}
