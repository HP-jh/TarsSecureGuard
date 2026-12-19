package io.tarssecureguard.companion.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.tarssecureguard.companion.data.BeaconInfo
import io.tarssecureguard.companion.data.GatewayConfig
import io.tarssecureguard.companion.data.GatewayUrl
import io.tarssecureguard.companion.data.SecureStore
import io.tarssecureguard.companion.node.CollabNode
import io.tarssecureguard.companion.node.HeartbeatService
import io.tarssecureguard.companion.node.NodeRuntime
import io.tarssecureguard.companion.node.RuntimeState
import io.tarssecureguard.companion.node.UdpBeacon
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class UiState(
    val loaded: Boolean = false,
    val config: GatewayConfig? = null,
    val runtime: RuntimeState = RuntimeState(),
    val beacons: List<BeaconInfo> = emptyList(),
    val scanning: Boolean = false,
    val busy: Boolean = false,
    val message: String = "",
)

class CompanionViewModel(app: Application) : AndroidViewModel(app) {
    private val store = SecureStore(app)
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    init {
        val cfg = store.load()
        _state.value = _state.value.copy(loaded = true, config = cfg)
        NodeRuntime.update { s ->
            if (cfg == null) s.copy(status = "未配置网关") else s.copy(status = "已保存配置，点击「保存并连接」启动节点")
        }
        viewModelScope.launch {
            NodeRuntime.state.collect { rt -> _state.value = _state.value.copy(runtime = rt) }
        }
    }

    fun saveAndStart(baseUrl: String, token: String, name: String, skills: List<String>, intervalSec: Int): Boolean {
        val normalized = GatewayUrl.normalize(baseUrl).getOrElse { e ->
            _state.value = _state.value.copy(message = e.message ?: "网关地址不合法")
            return false
        }
        if (token.isBlank()) {
            _state.value = _state.value.copy(message = "客户端令牌不能为空（tsgcol_ 开头）")
            return false
        }
        if (skills.isEmpty()) {
            _state.value = _state.value.copy(message = "至少启用一个本机技能")
            return false
        }
        val cfg = GatewayConfig(
            baseUrl = normalized,
            token = token.trim(),
            name = name.trim().ifBlank { "Android 手机节点" },
            skills = skills,
            intervalSec = intervalSec.coerceIn(10, 120),
        )
        return try {
            store.save(cfg)
            _state.value = _state.value.copy(config = cfg, message = "配置已加密保存，正在启动伴随节点…")
            val app = getApplication<Application>()
            val intent = android.content.Intent(app, HeartbeatService::class.java)
            androidx.core.content.ContextCompat.startForegroundService(app, intent)
            pollNow()
            true
        } catch (e: Exception) {
            _state.value = _state.value.copy(message = "保存失败：${e.message ?: e.javaClass.simpleName}")
            false
        }
    }

    fun pollNow() {
        val cfg = _state.value.config ?: return
        if (_state.value.busy) return
        _state.value = _state.value.copy(busy = true)
        viewModelScope.launch {
            try {
                val r = CollabNode.tick(getApplication(), cfg)
                _state.value = _state.value.copy(
                    busy = false,
                    message = if (r.executed > 0) "本轮执行 ${r.executed} 个任务" else "心跳正常",
                )
            } catch (e: Exception) {
                val msg = CollabNode.describeError(e)
                NodeRuntime.setDisconnected(msg)
                _state.value = _state.value.copy(busy = false, message = msg)
            }
        }
    }

    fun stopNode() {
        val app = getApplication<Application>()
        app.stopService(android.content.Intent(app, HeartbeatService::class.java))
        NodeRuntime.update { it.copy(running = false, connected = false, status = "已停止伴随节点") }
        _state.value = _state.value.copy(message = "已停止伴随节点")
    }

    fun clearAll() {
        stopNode()
        store.clear()
        NodeRuntime.update { RuntimeState() }
        _state.value = _state.value.copy(config = null, beacons = emptyList(), message = "已清除本机凭证")
    }

    fun scanBeacons() {
        if (_state.value.scanning) return
        _state.value = _state.value.copy(scanning = true, message = "正在监听局域网 TSG 信标（UDP 18891）…")
        viewModelScope.launch {
            try {
                val found = UdpBeacon.scan(4000)
                _state.value = _state.value.copy(
                    scanning = false,
                    beacons = found,
                    message = if (found.isEmpty()) "未发现网关信标：确认手机与网关同一局域网，或直接手填地址" else "发现 ${found.size} 个网关节点",
                )
            } catch (e: Exception) {
                _state.value = _state.value.copy(scanning = false, message = "局域网发现失败：${e.message ?: e.javaClass.simpleName}")
            }
        }
    }

    fun setMessage(msg: String) {
        _state.value = _state.value.copy(message = msg)
    }
}