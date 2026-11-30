// internal/webpanel/geo_api.go
// =====================================================================
// КОМПОНЕНТ: GEO-маршруты веб-панели (ТОЛЬКО ЧТЕНИЕ)
// РОЛЬ: Статус гео-базы и квитанция последней сборки.
// ДОКТРИНА: веб-панель — витрина, не пульт управления. Никаких
//
//	state-changing команд из браузера: это снимает целый класс атак
//	при угоне сессии. Управление базой — только TUI SETTINGS и CLI.
//
// =====================================================================
package webpanel

import (
	"net/http"

	"agl/config"
	"agl/internal/geo"
)

// registerGeoRoutes монтирует read-only GEO-API панели.
func registerGeoRoutes(mux *http.ServeMux, prefix string) {
	mux.HandleFunc(prefix+"api/geo/status", handleGeoStatus)
}

// handleGeoStatus отдаёт готовность базы и квитанцию последней сборки.
func handleGeoStatus(w http.ResponseWriter, r *http.Request) {
	if !config.C.WebHttpsPanelActive {
		panel404Stub(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	resp := map[string]interface{}{
		"ready":       geo.Ready(),
		"bin_path":    config.FileGeoBin,
		"auto_update": config.C.GeoAutoUpdate,
		"update_hour": config.C.GeoUpdateHour,
	}
	if rec, err := geo.LoadReceipt(); err == nil {
		resp["receipt"] = rec
	} else {
		resp["receipt"] = nil
	}
	renderJSON(w, resp)
}
