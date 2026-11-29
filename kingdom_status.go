package main

import (
	"net/http"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

func handleKingdomStatus(w http.ResponseWriter, r *http.Request) {
	if kingdomRegistry == nil {
		kernel.WriteJSON(w, map[string]interface{}{"error": "kingdom not initialized"})
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"taxonomy": kingdomRegistry.Taxonomy().ToJSON(),
		"legacy":   kingdomRegistry.ToLegacyModules(),
		"version":  version,
	})
}

// resolveInstallDataRoots sets installRoot and dataRoot from config or defaults.
// v4.15.1
