package io.tarssecureguard.companion.node

import android.content.Context
import io.tarssecureguard.companion.data.GatewayConfig
import io.tarssecureguard.companion.data.OutboxStore
import io.tarssecureguard.companion.data.PendingResult
import io.tarssecureguard.companion.data.Skills
import io.tarssecureguard.companion.data.TaskSummary
import io.tarssecureguard.companion.data.TsgApi
import io.tarssecureguard.companion.data.TsgHttpException
import kotlinx.coroutines.Dispatchers
import org.json.JSONObject
import kotlinx.coroutines.withContext

data class TickResult(val tasks: List<TaskSummary>, val executed: Int, val flushed: Int)

object CollabNode {
    /** 一轮完整协作：心跳 → 补发离线回执 → 拉收件箱 → 领取本机技能任务 → 执行 → 回传。 */
    suspend fun tick(context: Context, config: GatewayConfig): TickResult = withContext(Dispatchers.IO) {
        val api = TsgApi(config.baseUrl, config.token)
        val hb = api.heartbeat(config.name, config.skills, "android-companion/5.6.2")
        NodeRuntime.setConnected(hb.pending, hb.running, hb.serverTime)
        val outbox = OutboxStore(context)
        val flushed = outbox.flush(api)
        if (flushed > 0) NodeRuntime.log("补发离线回执 $flushed 条")

        val tasks = api.inbox()
        NodeRuntime.update { it.copy(tasks = tasks) }
        var executed = 0
        for (summary in tasks) {
            if (summary.status != "queued" || !Skills.executable(summary.skill, config.skills)) continue
            val claimed = api.claim(summary.id) ?: continue
            val (status, resultText, errorText) = executeSkill(context, api, claimed)
            try {
                api.result(claimed.id, status, resultText, errorText)
                NodeRuntime.log("任务 ${claimed.id}（${claimed.skill}）→ $status")
            } catch (e: Exception) {
                outbox.enqueue(PendingResult(claimed.id, status, resultText, errorText))
                NodeRuntime.log("回执暂存发件箱：${e.message ?: "网络错误"}")
            }
            executed++
        }
        if (executed > 0) {
            val fresh = runCatching { api.inbox() }.getOrNull()
            if (fresh != null) NodeRuntime.update { it.copy(tasks = fresh) }
        }
        TickResult(tasks, executed, flushed)
    }

    private fun executeSkill(context: Context, api: TsgApi, task: TaskSummary): Triple<String, String, String> {
        return try {
            when (task.skill) {
                "android.echo" -> {
                    val detail = task.payload.ifBlank { task.intent }.take(600)
                    Triple("completed", "Android 伴随节点已执行 ${task.id}：$detail", "")
                }
                "android.notify" -> {
                    val title = "TSG 任务：" + task.intent.ifBlank { task.skill }.take(40)
                    val body = task.payload.ifBlank { "来自 ${task.from.ifBlank { "网关" }} 的任务" }.take(300)
                    if (NotificationHelper.postTask(context, title, body)) {
                        Triple("completed", "已发送系统通知", "")
                    } else {
                        Triple("failed", "", "未授予通知权限（POST_NOTIFICATIONS），无法执行 android.notify")
                    }
                }
                "android.bridge" -> executeBridgeTask(api, task)
                else -> Triple("failed", "", "本机未实现技能 ${task.skill}")
            }
        } catch (e: Exception) {
            Triple("failed", "", "执行技能 ${task.skill} 失败：${e.message ?: e.javaClass.simpleName}")
        }
    }


    /** android.bridge：负载可写 {"runtime":"codex","prompt":"...","timeoutSeconds":60}，也支持纯文本自动选运行时。 */
    private fun executeBridgeTask(api: TsgApi, task: TaskSummary): Triple<String, String, String> {
        val raw = task.payload.ifBlank { task.intent }.trim()
        if (raw.isBlank()) return Triple("failed", "", "agent bridge 任务缺少 prompt")
        var runtime = ""
        var prompt = raw
        var timeout = 60
        if (raw.startsWith("{")) {
            try {
                val obj = JSONObject(raw)
                runtime = obj.optString("runtime", "").trim()
                prompt = obj.optString("prompt", "").trim()
                timeout = obj.optInt("timeoutSeconds", 60).coerceIn(5, 300)
            } catch (e: Exception) {
                return Triple("failed", "", "agent bridge 负载 JSON 非法：${e.message ?: "解析错误"}")
            }
        }
        if (prompt.isBlank()) return Triple("failed", "", "agent bridge 任务缺少 prompt")
        val resp = api.agentRun(runtime, prompt, timeout)
        val result = resp.optJSONObject("result") ?: return Triple("failed", "", "网关未返回 result")
        val status = result.optString("status", "")
        val output = result.optString("output", "").take(4000)
        val error = result.optString("error", "")
        return if (status == "completed") {
            Triple("completed", output.ifBlank { "网关已执行 ${result.optString("runtime", runtime)}" }, "")
        } else {
            Triple("failed", output.take(1000), error.ifBlank { "智能体运行状态：$status" })
        }
    }

    fun describeError(e: Exception): String = when (e) {
        is TsgHttpException -> when (e.code) {
            401 -> "令牌无效、已吊销或已过期，请重新生成客户端令牌"
            404 -> "网关未开启协作面（state/collab-policy.json enabled=false）或地址不是网关根地址"
            else -> "网关返回 HTTP ${e.code}：${e.message}"
        }
        else -> "连接失败：${e.message ?: e.javaClass.simpleName}"
    }
}