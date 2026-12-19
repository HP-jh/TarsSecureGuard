package main

// buildprofile.go —— 编译期裁剪档案（E2）。
//
// 三档档案：
//   tsg_full   完整网关（默认，无标签构建）
//   tsg_node   网关节点：保留聊天/工具/安全，去掉模型下载、自动拉起、扩展器、职业系统
//   tsg_sensor 传感器节点：只留安全判定、统计、资源守护，其余全部禁止
//
// 档案是"编译期上限"，运行时模块开关只能在其之内收回，不能越界放开：
//   - initModuleDefaults / applyModulesFromConfig 里 profileAllowsModule 参与默认值
//   - setModuleEnabled 拒绝把档案禁止的模块打开
//   - moduleEnabledByID 的兜底默认值同样受档案约束
// 这样即使配置文件写了 module=true，sensor 固件也不会把聊天栈拉起来。

const (
	profileFull   = "full"
	profileNode   = "node"
	profileSensor = "sensor"
)

// profileDenied 每档禁止的模块（full 不列）。
// 用"禁止清单"而不是"允许清单"：新增模块默认跟随全量档，只有明确要裁剪时才加进来，
// 避免新人加模块后传感器档"悄悄少了一块"却没人发现。
var profileDenied = map[string][]string{
	profileFull: nil,
	profileNode: {
		"modelDownload", "autoStartModel", "extender", "persona", "keypointOrchestration", "agentBridge", "mindmap",
	},
	profileSensor: {
		"chatApi", "localModels", "modelDownload", "autoStartModel", "cloudModels",
		"webSearch", "webFetch", "openapiTools", "mcpExternal", "builtinTools",
		"customTools", "customAgents", "memory", "urgentChat", "smartRouter",
		"scoreBoard", "capabilityHub", "tokenMeter", "connectors", "adaptive",
		"extender", "persona", "sidecarHub", "contextGov", "autoDiscovery",
		"hardwareAdvisor", "modelLibrary", "keypointOrchestration", "agentBridge", "mindmap",
	},
}

// profileAllowsModule 该模块在当前编译档案下是否允许运行。
// 未知模块一律按"允许"处理，由注册表自身兜底（未知 ID 在开关接口里会被拒）。
func profileAllowsModule(id string) bool {
	return !deniedIn(buildProfile, id)
}

// deniedIn 指定档案是否裁掉某模块（测试与设计书对照用）。
func deniedIn(prof, id string) bool {
	for _, d := range profileDenied[prof] {
		if d == id {
			return true
		}
	}
	return false
}

// profileName 当前二进制所属档案（用于日志、/api/modules 展示）。
func profileName() string {
	switch buildProfile {
	case profileNode, profileSensor:
		return buildProfile
	default:
		return profileFull
	}
}

// profileDeniedCount 该档裁掉的模块数（doctor 面板展示用）。
func profileDeniedCount() int {
	return len(profileDenied[profileName()])
}
