package platform

// DiskUsage 磁盘容量（字节）。平台实现各写一份 GetDiskUsage：Unix 走 Statfs，
// Windows 走 kernel32!GetDiskFreeSpaceExW。结构体放在这里，根包用类型别名沿用旧名。
type DiskUsage struct {
	Total uint64
	Free  uint64
}
