package main

// 默认密钥通道的生命周期（v5.5.63 实验分支 exp/default-key-keychannel）。
//
// 问题不是一个 bug，是一个"永久后门"：
//   - 全新安装时 ensure 逻辑会显式写 security.defaultKeyAllowed=true，
//     于是公开常量 "tars-gateway-key" 就是一个能拿 global_admin 的凭据。
//   - 它只在"用户在设置里换了真密钥"后才自然失效；用户忘了换，它就一直在。
//   - config.json 里又没有明确的到期点，所以这不是"临时放宽"，是"默认永久"。
//
// 本文件的立场：默认密钥只在"这台机器还没完成引导"这一段时间里存在，
// 一旦引导完成（或任何路径写入了真密钥），通道立即关闭并落审计。
// 反向操作仍然保留：手工写 defaultKeyAllowed=true 可以重开（本机单用户场景）。
//
// 关掉不等于锁死：关之前会确保 security.apiKey 已经是一个真密钥，
// 若此刻仍是占位值，则先轮换出一把随机密钥写进 gateway-key.txt 再关，
// 避免"引导完成 + 密钥还是占位"这一步把用户挡在门外。

// closeDefaultKeyChannel 把默认密钥通道置为关闭，并保证有一把可用真钥。
// 返回 (是否发生过变更, 提示信息)。
// 调用方不要再持 cfgMu，本函数内部会自己加锁。
func closeDefaultKeyChannel(reason string) (bool, string) {
	cfgMu.Lock()
	allowed := cfg.Security.DefaultKeyAllowed != nil && *cfg.Security.DefaultKeyAllowed
	key := cfg.Security.APIKey
	needRotate := key == "" || key == apiKeyDefault || key == "CHANGE-ME-GENERATE-UUID"
	if !allowed && !needRotate {
		cfgMu.Unlock()
		return false, ""
	}
	if !needRotate {
		f := false
		cfg.Security.DefaultKeyAllowed = &f
		cfgMu.Unlock()
		saveConfig()
		auditLog("DEFAULT_KEY_CHANNEL_CLOSED", "system",
			"默认密钥通道已关闭（"+reason+"）：security.defaultKeyAllowed=false；管理面只接受 security.apiKey 或用户密钥")
		return true, "默认密钥通道已关闭"
	}
	cfgMu.Unlock()
	// 先把真密钥轮换出来（rotateGatewayKey 自己写 gateway-key.txt，不持 cfgMu）
	newKey := rotateGatewayKey()
	cfgMu.Lock()
	cfg.Security.APIKey = newKey
	f := false
	cfg.Security.DefaultKeyAllowed = &f
	cfgMu.Unlock()
	saveConfig()
	auditLog("DEFAULT_KEY_CHANNEL_CLOSED", "system",
		"默认密钥通道已关闭（"+reason+"），且原密钥仍是占位值，已轮换为随机密钥（见 gateway-key.txt）")
	auditLog("SECURITY_KEY_ROTATED", "system",
		"默认密钥通道关闭时密钥仍为占位值，已生成随机密钥并写入 gateway-key.txt（0600）")
	return true, "默认密钥通道已关闭，新密钥见 gateway-key.txt"
}

// defaultKeyChannelState 给面板/医生/自检复用的一句话状态。
func defaultKeyChannelState() (open bool, detail string) {
	cfgMu.RLock()
	allowed := cfg.Security.DefaultKeyAllowed != nil && *cfg.Security.DefaultKeyAllowed
	key := cfg.Security.APIKey
	cfgMu.RUnlock()
	placeholder := key == "" || key == apiKeyDefault || key == "CHANGE-ME-GENERATE-UUID"
	switch {
	case allowed && placeholder:
		return true, "默认密钥仍可用（security.apiKey 还是占位值）"
	case allowed && !placeholder:
		return true, "默认密钥被显式放行，但 security.apiKey 已是真密钥"
	case !allowed && placeholder:
		return false, "默认密钥已关闭，且密钥是占位值——注意：此时没有任何可用管理密钥，需先写 config.json 或重跑引导"
	default:
		return false, "默认密钥已关闭，管理面只认真实密钥"
	}
}
