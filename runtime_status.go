package main

// modelState 返回本地模型运行状态与当前模型 id（并发安全快照）
func modelState() (bool, string) {
	modelMu.Lock()
	defer modelMu.Unlock()
	return modelRunning, currentModel
}
