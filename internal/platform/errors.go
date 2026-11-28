// errors.go —— C1 优化项：哨兵错误。
//
// 目标语义：平台采集层必须区分三种结果——
//  1. 拿到了数据（哪怕结果是空的，也是"查过了、确实是空"）；
//  2. 没权限拿（ErrNoPermission）：数据存在但当前进程读不到，上层不得
//     把它渲染成"系统很干净"；
//  3. 数据源不存在（ErrUnavailable）：工具/通道在这台机器上压根没有。
//
// 上层用 errors.Is 判断，不要做字符串匹配。
package platform

import "errors"

// ErrNoPermission 表示数据存在但当前进程权限不足（如 Windows Security
// 事件通道需要管理员、Android iptables 需要 root）。
var ErrNoPermission = errors.New("platform: 权限不足，无法读取该数据源")

// ErrUnavailable 表示数据源在本机不可用（工具缺失、通道未安装、
// 非 systemd 系统等），与"没权限"和"查到空结果"是两回事。
var ErrUnavailable = errors.New("platform: 数据源在本机不可用")

// ErrHardeningUnsupported 表示当前平台没有实现加固状态采集
// （HardeningProber 可选接口）。
var ErrHardeningUnsupported = errors.New("platform: 当前平台不支持加固状态采集")
