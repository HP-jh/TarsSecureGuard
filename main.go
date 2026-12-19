package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "doctor":
			runDoctor(os.Args[2:])
			return
		case "update":
			runUpdate(os.Args[2:])
			return
		case "version", "-v", "--version":
			fmt.Println("TarsSecureGuard v" + version)
			return
		}
	}
	noBrowser = scanNoBrowserFlag(os.Args)
	desktopForce, desktopDisable = scanDesktopFlags(os.Args)
	launchClient = scanLaunchClientFlag(os.Args)
	if mcpIsStdioFlag(os.Args[1:]) {
		initFileLogging()
		resolveConfigPath()
		loadConfig()
		exitOnConfigLoadErr()
		loadGuardState()
		ipRepLoad()
		rtLoad()
		sbLoadLMEval()
		runMCPStdio()
		return
	}
	runGateway()
}
