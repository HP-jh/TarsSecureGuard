//go:build !linux || android

package hostguard

import "errors"

// ScanAgentEnv 在非 Linux 平台暂不提供：Windows 需要 PEB/Token 级读取，成本另算。
func ScanAgentEnv(uid int, binary string) (EnvScan, error) {
	return EnvScan{UID: uid, Binary: binary, Matches: []EnvMatch{}}, errors.New("envscan 当前只支持 Linux")
}
