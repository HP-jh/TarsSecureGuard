package io.tarssecureguard.companion.ui

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.tarssecureguard.companion.data.BeaconInfo
import io.tarssecureguard.companion.data.GatewayConfig
import io.tarssecureguard.companion.data.TaskSummary
import io.tarssecureguard.companion.data.TokenMask
import io.tarssecureguard.companion.node.NotificationHelper

@Composable
fun TsgApp(vm: CompanionViewModel) {
    val state by vm.state.collectAsState()
    val ctx = LocalContext.current
    var tab by rememberSaveable { mutableStateOf(0) }
    var url by rememberSaveable { mutableStateOf("") }
    var token by rememberSaveable { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf("Android 手机节点") }
    var interval by rememberSaveable { mutableStateOf("15") }
    var echoOn by rememberSaveable { mutableStateOf(true) }
    var notifyOn by rememberSaveable { mutableStateOf(true) }
    var bridgeOn by rememberSaveable { mutableStateOf(false) }
    var showToken by rememberSaveable { mutableStateOf(false) }
    var confirmClear by rememberSaveable { mutableStateOf(false) }

    val permLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!granted) vm.setMessage("未授予通知权限：android.notify 任务会失败，可在系统设置里补开")
    }

    LaunchedEffect(state.loaded) {
        val c = state.config
        if (c != null && url.isBlank()) {
            url = c.baseUrl
            token = c.token
            name = c.name
            interval = c.intervalSec.toString()
            echoOn = c.skills.contains("android.echo")
            notifyOn = c.skills.contains("android.notify")
            bridgeOn = c.skills.contains("android.bridge")
        }
    }

    fun activeSkills(): List<String> = buildList {
        if (echoOn) add("android.echo")
        if (notifyOn) add("android.notify")
        if (bridgeOn) add("android.bridge")
    }

    fun save() {
        if (Build.VERSION.SDK_INT >= 33 && !NotificationHelper.canNotify(ctx)) {
            permLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        vm.saveAndStart(url, token, name, activeSkills(), interval.toIntOrNull() ?: 15)
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Brush.verticalGradient(listOf(Color(0xFF050912), BgMid, Color(0xFF080D18))))
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .statusBarsPadding()
                .navigationBarsPadding()
        ) {
            Column(
                modifier = Modifier
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 10.dp)
            ) {
                Header(state.config)
                Spacer(Modifier.height(12.dp))
                HeroCard(
                    config = state.config,
                    runtime = state.runtime,
                    busy = state.busy,
                    onPoll = { vm.pollNow() },
                    onStop = { vm.stopNode() },
                )
                if (state.message.isNotBlank()) {
                    Spacer(Modifier.height(10.dp))
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = AccentBlue.copy(alpha = 0.12f),
                        modifier = Modifier.fillMaxWidth().border(1.dp, AccentBlue.copy(alpha = 0.22f), RoundedCornerShape(14.dp)),
                    ) {
                        Text(
                            state.message,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                            color = TextPrimary,
                            fontSize = 12.5.sp,
                            lineHeight = 18.sp,
                        )
                    }
                }
                Spacer(Modifier.height(14.dp))
                when (tab) {
                    0 -> {
                        PairCard(
                            url = url, onUrl = { url = it },
                            token = token, onToken = { token = it },
                            name = name, onName = { name = it },
                            interval = interval, onInterval = { interval = it },
                            echoOn = echoOn, onEcho = { echoOn = it },
                            notifyOn = notifyOn, onNotify = { notifyOn = it },
                            bridgeOn = bridgeOn, onBridge = { bridgeOn = it },
                            showToken = showToken, onToggleShowToken = { showToken = !showToken },
                            onSave = { save() },
                        )
                        Spacer(Modifier.height(12.dp))
                        DiscoveryCard(
                            scanning = state.scanning,
                            beacons = state.beacons,
                            onScan = { vm.scanBeacons() },
                            onUse = { b ->
                                url = b.endpoint
                                vm.setMessage("已填入 ${b.endpoint}，请补全客户端令牌后保存并连接")
                                tab = 0
                            },
                        )
                    }
                    1 -> {
                        TasksCard(tasks = state.runtime.tasks, busy = state.busy, onRefresh = { vm.pollNow() })
                        Spacer(Modifier.height(12.dp))
                        LogsCard(logs = state.runtime.logs)
                    }
                    else -> {
                        PairCard(
                            url = url, onUrl = { url = it },
                            token = token, onToken = { token = it },
                            name = name, onName = { name = it },
                            interval = interval, onInterval = { interval = it },
                            echoOn = echoOn, onEcho = { echoOn = it },
                            notifyOn = notifyOn, onNotify = { notifyOn = it },
                            bridgeOn = bridgeOn, onBridge = { bridgeOn = it },
                            showToken = showToken, onToggleShowToken = { showToken = !showToken },
                            onSave = { save() },
                        )
                        Spacer(Modifier.height(12.dp))
                        AboutCard()
                        Spacer(Modifier.height(12.dp))
                        Card(
                            colors = CardDefaults.cardColors(containerColor = Panel.copy(alpha = 0.92f)),
                            shape = RoundedCornerShape(18.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("本机凭证", fontWeight = FontWeight.SemiBold, color = TextPrimary)
                                Text(
                                    "令牌由 Android Keystore AES-GCM 加密后保存在应用私有目录；清除后需重新生成 tsgcol_ 令牌。",
                                    color = TextSecondary, fontSize = 12.5.sp, lineHeight = 18.sp,
                                )
                                if (!confirmClear) {
                                    OutlinedButton(onClick = { confirmClear = true }, modifier = Modifier.fillMaxWidth()) {
                                        Text("清除本机凭证并停止节点", color = Danger)
                                    }
                                } else {
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        OutlinedButton(onClick = { confirmClear = false }, modifier = Modifier.weight(1f)) { Text("取消") }
                                        Button(
                                            onClick = { confirmClear = false; vm.clearAll(); url = ""; token = "" },
                                            colors = ButtonDefaults.buttonColors(containerColor = Danger),
                                            modifier = Modifier.weight(1f),
                                        ) { Text("确认清除") }
                                    }
                                }
                            }
                        }
                    }
                }
                Spacer(Modifier.height(16.dp))
            }
            BottomTabs(tab = tab, onTab = { tab = it })
        }
    }
}

@Composable
private fun Header(config: GatewayConfig?) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(38.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(Brush.linearGradient(listOf(Color(0xFF93C5FD), AccentBlue, AccentIndigo))),
            contentAlignment = Alignment.Center,
        ) {
            Text("T", color = Color.White, fontWeight = FontWeight.Black, fontSize = 21.sp)
        }
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text("TarsSecureGuard", color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 19.sp, letterSpacing = (-0.4).sp)
            Text(
                if (config == null) "Android 伴随节点 · 原生 Kotlin" else "Android 伴随节点 · ${config.name}",
                color = TextSecondary, fontSize = 11.5.sp,
            )
        }
        Surface(shape = RoundedCornerShape(999.dp), color = Color.White.copy(alpha = 0.07f)) {
            Text("v5.6.2", modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp), color = AccentCyan, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun HeroCard(
    config: GatewayConfig?,
    runtime: io.tarssecureguard.companion.node.RuntimeState,
    busy: Boolean,
    onPoll: () -> Unit,
    onStop: () -> Unit,
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(22.dp))
            .background(
                Brush.linearGradient(
                    listOf(
                        if (runtime.connected) Color(0xFF12304A) else Color(0xFF1D2338),
                        Color(0xFF172554),
                        Color(0xFF111827),
                    )
                )
            )
            .border(1.dp, Color.White.copy(alpha = 0.12f), RoundedCornerShape(22.dp))
            .padding(18.dp)
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    Modifier
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(if (runtime.connected) AccentGreen else Color(0xFF8B949E))
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    if (runtime.connected) "节点在线" else if (runtime.running) "正在连接 / 重试" else "节点未运行",
                    color = TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 15.sp,
                )
                Spacer(Modifier.weight(1f))
                if (runtime.running) Tag("前台服务运行中", AccentGreen)
            }
            Text(
                runtime.status,
                color = Color(0xFFD7E3F4), fontSize = 13.sp, lineHeight = 19.sp,
            )
            if (config != null) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(config.baseUrl, color = AccentCyan, fontSize = 12.sp, modifier = Modifier.weight(1f))
                    Text(TokenMask.mask(config.token), color = TextSecondary, fontSize = 11.5.sp, fontFamily = FontFamily.Monospace)
                }
                Text(
                    "技能：${config.skills.joinToString(" · ")}  ·  心跳间隔 ${config.intervalSec}s  ·  收件箱 ${runtime.tasks.size}",
                    color = TextSecondary, fontSize = 11.5.sp,
                )
            } else {
                Text("先在下方填入网关地址与 tsgcol_ 客户端令牌；网关需启用协作面。", color = TextSecondary, fontSize = 12.5.sp, lineHeight = 18.sp)
            }
            Spacer(Modifier.height(2.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = onPoll,
                    enabled = config != null && !busy,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp),
                ) { Text(if (busy) "心跳中…" else "立即心跳") }
                if (runtime.running) {
                    OutlinedButton(onClick = onStop, modifier = Modifier.weight(1f), shape = RoundedCornerShape(12.dp)) { Text("停止节点") }
                }
            }
        }
    }
}

@Composable
private fun PairCard(
    url: String, onUrl: (String) -> Unit,
    token: String, onToken: (String) -> Unit,
    name: String, onName: (String) -> Unit,
    interval: String, onInterval: (String) -> Unit,
    echoOn: Boolean, onEcho: (Boolean) -> Unit,
    notifyOn: Boolean, onNotify: (Boolean) -> Unit,
    bridgeOn: Boolean, onBridge: (Boolean) -> Unit,
    showToken: Boolean, onToggleShowToken: () -> Unit,
    onSave: () -> Unit,
) {
    SectionCard("连接网关", "客户端令牌与网关管理登录令牌相互独立；本项目不保存网关私钥。") {
        OutlinedTextField(
            value = url,
            onValueChange = onUrl,
            label = { Text("网关地址（如 http://192.168.1.10:18889）") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp),
        )
        OutlinedTextField(
            value = token,
            onValueChange = onToken,
            label = { Text("客户端令牌 tsgcol_…") },
            singleLine = true,
            visualTransformation = if (showToken) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                TextButton(onClick = onToggleShowToken) { Text(if (showToken) "隐藏" else "显示", fontSize = 12.sp) }
            },
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp),
        )
        OutlinedTextField(
            value = name,
            onValueChange = onName,
            label = { Text("节点名称") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp),
        )
        OutlinedTextField(
            value = interval,
            onValueChange = { v -> onInterval(v.filter { it.isDigit() }.take(3)) },
            label = { Text("心跳间隔（10–120 秒）") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp),
        )
        Text("本机技能（未启用/未实现的技能不会领取任务）", color = TextSecondary, fontSize = 12.sp)
        SkillRow("android.echo", "回显任务负载，用于验证跨端派工闭环", echoOn, onEcho)
        SkillRow("android.notify", "收到任务后发系统通知（需要通知权限）", notifyOn, onNotify)
        SkillRow("android.bridge", "经网关只读沙箱调用 Codex/OpenCode 等开源智能体", bridgeOn, onBridge)
        Button(
            onClick = onSave,
            modifier = Modifier.fillMaxWidth().height(46.dp),
            shape = RoundedCornerShape(13.dp),
            colors = ButtonDefaults.buttonColors(containerColor = AccentBlue),
        ) { Text("保存并连接", fontWeight = FontWeight.Bold) }
    }
}

@Composable
private fun SkillRow(skill: String, desc: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(Color.White.copy(alpha = 0.035f))
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(skill, color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace)
            Text(desc, color = TextSecondary, fontSize = 11.5.sp, lineHeight = 16.sp)
        }
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun DiscoveryCard(
    scanning: Boolean,
    beacons: List<BeaconInfo>,
    onScan: () -> Unit,
    onUse: (BeaconInfo) -> Unit,
) {
    SectionCard("局域网设备发现", "监听 UDP 18891 的 TSG-DISCOVER/1 信标（只读展示，不伪造网关签名卡）；发现后仍由网关管理面信任该设备。") {
        OutlinedButton(
            onClick = onScan,
            enabled = !scanning,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp),
        ) { Text(if (scanning) "监听中（约 4 秒）…" else "扫描附近网关") }
        if (beacons.isEmpty() && !scanning) {
            Text("尚未发现节点。可先点扫描，或直接在上方手填网关地址。", color = TextSecondary, fontSize = 12.sp, lineHeight = 18.sp)
        }
        beacons.forEach { b ->
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(Color.White.copy(alpha = 0.04f))
                    .padding(10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text("${b.nodeId} · ${b.agentId}", color = TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    Text("${b.endpoint} · 来源 ${b.address} · level ${b.level}", color = TextSecondary, fontSize = 11.5.sp)
                }
                TextButton(onClick = { onUse(b) }) { Text("填入地址") }
            }
        }
    }
}

@Composable
private fun TasksCard(tasks: List<TaskSummary>, busy: Boolean, onRefresh: () -> Unit) {
    SectionCard("协作收件箱", "仅展示网关发给本客户端的最近任务；心跳 / 领取 / 回执全部经 /api/collab/client/*。") {
        OutlinedButton(onClick = onRefresh, enabled = !busy, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(12.dp)) {
            Text(if (busy) "同步中…" else "立即同步收件箱")
        }
        if (tasks.isEmpty()) {
            Text("收件箱为空。先在网关「关键点与画布 → 跨客户端智能体协作」登记本设备并派发任务。", color = TextSecondary, fontSize = 12.5.sp, lineHeight = 18.sp)
        }
        tasks.forEach { t ->
            val color = when (t.status) {
                "completed" -> AccentGreen
                "failed" -> Danger
                "running" -> AccentCyan
                else -> AccentBlue
            }
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(13.dp))
                    .background(Color.White.copy(alpha = 0.035f))
                    .border(1.dp, Color.White.copy(alpha = 0.06f), RoundedCornerShape(13.dp))
                    .padding(11.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(t.skill, color = TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                    Tag(t.status, color)
                }
                Text("${t.id} · ${t.from} → ${t.to}", color = TextSecondary, fontSize = 11.sp)
                if (t.intent.isNotBlank()) Text(t.intent, color = TextPrimary, fontSize = 12.5.sp, lineHeight = 18.sp)
                if (t.payload.isNotBlank()) {
                    Text(t.payload.take(180), color = TextSecondary, fontSize = 11.5.sp, lineHeight = 17.sp)
                }
            }
        }
    }
}

@Composable
private fun LogsCard(logs: List<String>) {
    SectionCard("运行日志", "最近 24 条，仅保存在本机内存；不含令牌与请求头。") {
        if (logs.isEmpty()) {
            Text("暂无日志。", color = TextSecondary, fontSize = 12.sp)
        }
        logs.forEach { line ->
            Text(line, color = TextSecondary, fontSize = 11.5.sp, lineHeight = 17.sp, fontFamily = FontFamily.Monospace)
        }
    }
}

@Composable
private fun AboutCard() {
    SectionCard("协议与边界", "这是设备组网里的伴随节点，不是第二个网关。") {
        Text(
            "· 接入：/api/collab/client/heartbeat → inbox → claim → result\n" +
                "· 发现：UDP 18891 监听 TSG-DISCOVER/1，不广播签名卡；信任由网关管理面完成\n" +
                "· 安全：Keystore AES-GCM 存凭证；明文 HTTP 仅允许本机/局域网，公网必须 HTTPS\n" +
                "· targetSdk 36：不申请 Android 17 才引入的 ACCESS_LOCAL_NETWORK\n" +
                "· 不做本地模型推理；后续每次改动两端各自独立维护代码",
            color = TextSecondary, fontSize = 12.5.sp, lineHeight = 20.sp,
        )
    }
}

@Composable
private fun SectionCard(title: String, subtitle: String, content: @Composable () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = Panel.copy(alpha = 0.92f)),
        shape = RoundedCornerShape(18.dp),
        modifier = Modifier.fillMaxWidth().border(1.dp, Color.White.copy(alpha = 0.08f), RoundedCornerShape(18.dp)),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text(title, color = TextPrimary, fontWeight = FontWeight.Bold, fontSize = 16.sp, letterSpacing = (-0.2).sp)
            Text(subtitle, color = TextSecondary, fontSize = 12.sp, lineHeight = 18.sp)
            HorizontalDivider(color = Color.White.copy(alpha = 0.07f))
            content()
        }
    }
}

@Composable
private fun Tag(text: String, color: Color) {
    Surface(shape = RoundedCornerShape(999.dp), color = color.copy(alpha = 0.16f)) {
        Text(text, modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp), color = color, fontSize = 10.5.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun BottomTabs(tab: Int, onTab: (Int) -> Unit) {
    val labels = listOf("概览", "任务", "设置")
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(Color(0xFF0A1120).copy(alpha = 0.96f))
            .border(width = 0.dp, color = Color.Transparent)
            .padding(horizontal = 12.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        labels.forEachIndexed { i, label ->
            val active = tab == i
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(13.dp))
                    .background(if (active) Brush.verticalGradient(listOf(AccentBlue.copy(alpha = 0.32f), AccentIndigo.copy(alpha = 0.20f))) else Brush.verticalGradient(listOf(Color.Transparent, Color.Transparent)))
                    .border(1.dp, if (active) AccentBlue.copy(alpha = 0.45f) else Color.Transparent, RoundedCornerShape(13.dp))
                    .clickable { onTab(i) }
                    .padding(vertical = 10.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(label, color = if (active) TextPrimary else TextSecondary, fontSize = 13.sp, fontWeight = if (active) FontWeight.Bold else FontWeight.Medium)
            }
        }
    }
}