package main

import (
	"os"
	"path/filepath"

	"github.com/HP-jh/TarsSecureGuard/pkg/data"
)

func resolveInstallDataRoots() {
	installRoot = cfg.InstallRoot
	if installRoot == "" {
		installRoot = os.Getenv("TARS_INSTALL_ROOT")
	}
	if installRoot == "" {
		home, _ := os.UserHomeDir()
		installRoot = filepath.Join(home, ".tars", "install")
	}
	dataRoot = cfg.DataRoot
	if dataRoot == "" {
		dataRoot = os.Getenv("TARS_DATA_ROOT")
	}
	if dataRoot == "" {
		home, _ := os.UserHomeDir()
		dataRoot = filepath.Join(home, ".tars", "data")
	}
	// Ensure data dirs exist and migrate
	dm := data.New(dataRoot)
	_ = dm.EnsureAll()
	_ = dm.Migrate()
	// Ensure install root exists
	_ = os.MkdirAll(installRoot, 0755)
}
