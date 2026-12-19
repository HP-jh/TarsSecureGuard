package io.tarssecureguard.companion.node

import io.tarssecureguard.companion.data.TaskSummary
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class RuntimeState(
    val connected: Boolean = false,
    val running: Boolean = false,
    val status: String = "未配置网关",
    val lastHeartbeatMs: Long = 0L,
    val pending: Int = 0,
    val runningTasks: Int = 0,
    val tasks: List<TaskSummary> = emptyList(),
    val logs: List<String> = emptyList(),
)

/** 进程内共享状态：前台服务与界面观察同一份 StateFlow。 */
object NodeRuntime {
    private val _state = MutableStateFlow(RuntimeState())
    val state: StateFlow<RuntimeState> = _state.asStateFlow()

    fun update(transform: (RuntimeState) -> RuntimeState) {
        _state.value = transform(_state.value)
    }

    fun log(message: String) {
        val line = "${System.currentTimeMillis() / 1000}s · $message"
        update { it.copy(logs = (listOf(line) + it.logs).take(24)) }
    }

    fun setConnected(pending: Int, runningTasks: Int, serverTime: String) {
        update {
            it.copy(
                connected = true,
                status = "已连接网关" + if (serverTime.isNotBlank()) " · 服务器时间 $serverTime" else "",
                lastHeartbeatMs = System.currentTimeMillis(),
                pending = pending,
                runningTasks = runningTasks,
            )
        }
    }

    fun setDisconnected(message: String) {
        update { it.copy(connected = false, status = message) }
    }
}