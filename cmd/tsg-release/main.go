// tsg-release —— v5.8.2 发布信任链命令行：生成/校验 release-manifest.json、SHA256SUMS 与 SBOM。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/HP-jh/TarsSecureGuard/internal/release"
)

func usage() {
	fmt.Fprintln(os.Stderr, "usage: tsg-release manifest -dir dist -version 5.8.2 [-commit SHA] [-exclude name,...] | verify -dir dist")
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "manifest":
		fs := flag.NewFlagSet("manifest", flag.ExitOnError)
		dir := fs.String("dir", "dist", "artifact directory")
		ver := fs.String("version", "", "release version (with or without v)")
		commit := fs.String("commit", "", "source commit")
		goos := fs.String("os", "", "target GOOS (default host)")
		goarch := fs.String("arch", "", "target GOARCH (default host)")
		_ = fs.Parse(os.Args[2:])
		m, err := release.Generate(*dir, release.Options{Version: *ver, Commit: *commit, GOOS: *goos, GOARCH: *goarch})
		if err != nil {
			fmt.Fprintln(os.Stderr, "tsg-release manifest:", err)
			os.Exit(1)
		}
		fmt.Printf("manifest ok: version=%s artifacts=%d checksums=%s sbom=%s\n", m.Version, len(m.Artifacts), m.ChecksumsFile, m.SBOMFile)
	case "verify":
		fs := flag.NewFlagSet("verify", flag.ExitOnError)
		dir := fs.String("dir", "dist", "artifact directory")
		_ = fs.Parse(os.Args[2:])
		res := release.Verify(*dir)
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
		if !res.OK {
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}
