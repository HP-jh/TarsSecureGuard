package shell

// LogArgs 供网关审计层压缩参数摘要（truncateForLog 的导出形态）。
func LogArgs(args []string) string { return truncateForLog(args) }
