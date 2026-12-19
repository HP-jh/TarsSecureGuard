package io.tarssecureguard.companion.node

import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.ServiceCompat
import io.tarssecureguard.companion.data.SecureStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/** 前台服务：应用退到后台后仍按间隔心跳、拉任务并回执；无常驻唤醒锁。 */
class HeartbeatService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null

    override fun onCreate() {
        super.onCreate()
        NotificationHelper.ensureChannels(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val initial = NotificationHelper.ongoing(this, "正在连接网关…")
        val type = if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC else 0
        ServiceCompat.startForeground(this, NotificationHelper.ONGOING_ID, initial, type)
        NodeRuntime.update { it.copy(running = true, status = "正在连接网关…") }
        if (job?.isActive == true) return START_STICKY
        job = scope.launch {
            var backoffMs = 5_000L
            while (isActive) {
                val config = SecureStore(this@HeartbeatService).load()
                if (config == null) {
                    NodeRuntime.setDisconnected("未配置网关")
                    break
                }
                try {
                    CollabNode.tick(this@HeartbeatService, config)
                    backoffMs = 5_000L
                    val nm = getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager
                    nm.notify(NotificationHelper.ONGOING_ID, NotificationHelper.ongoing(this@HeartbeatService, NodeRuntime.state.value.status))
                } catch (e: Exception) {
                    val msg = CollabNode.describeError(e)
                    NodeRuntime.setDisconnected(msg)
                    NodeRuntime.log(msg)
                    val nm = getSystemService(NOTIFICATION_SERVICE) as android.app.NotificationManager
                    nm.notify(NotificationHelper.ONGOING_ID, NotificationHelper.ongoing(this@HeartbeatService, msg))
                    // 401/404 不是瞬时网络抖动：降低重试频率，避免刷屏与无意义请求
                    if ((e as? io.tarssecureguard.companion.data.TsgHttpException)?.code in listOf(401, 404)) backoffMs = 60_000L
                }
                val waitMs = if (config != null) config.intervalSec * 1000L else 15_000L
                delay(if (backoffMs > waitMs) backoffMs else waitMs)
            }
            stopSelf()
        }
        return START_STICKY
    }

    override fun onDestroy() {
        job?.cancel()
        scope.cancel()
        NodeRuntime.update { it.copy(running = false) }
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null
}