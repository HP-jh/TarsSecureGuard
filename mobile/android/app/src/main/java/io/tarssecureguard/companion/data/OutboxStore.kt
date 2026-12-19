package io.tarssecureguard.companion.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class PendingResult(val taskId: String, val status: String, val result: String, val error: String)

/** 断网时把任务回执写入本地发件箱；恢复连接后先补发回执再拉新任务。 */
class OutboxStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("tsg_outbox", Context.MODE_PRIVATE)

    @Synchronized
    fun enqueue(item: PendingResult) {
        val list = read().filterNot { it.taskId == item.taskId }.toMutableList()
        list.add(item)
        write(list.takeLast(50))
    }

    @Synchronized
    fun pending(): List<PendingResult> = read()

    @Synchronized
    fun remove(taskId: String) {
        write(read().filterNot { it.taskId == taskId })
    }

    fun flush(api: TsgApi): Int {
        var sent = 0
        pending().forEach { item ->
            try {
                api.result(item.taskId, item.status, item.result, item.error)
                remove(item.taskId)
                sent++
            } catch (e: TsgHttpException) {
                if (e.code in 400..499 && e.code != 401 && e.code != 404) remove(item.taskId)
            } catch (_: Exception) {
                // 网络仍不可用：保留发件箱，下一轮再试
            }
        }
        return sent
    }

    private fun read(): List<PendingResult> {
        val raw = prefs.getString("items", "[]") ?: "[]"
        return try {
            val arr = JSONArray(raw)
            val out = ArrayList<PendingResult>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val id = o.optString("taskId")
                if (id.isBlank()) continue
                out.add(PendingResult(id, o.optString("status", "failed"), o.optString("result"), o.optString("error")))
            }
            out
        } catch (e: Exception) {
            emptyList()
        }
    }

    private fun write(list: List<PendingResult>) {
        val arr = JSONArray()
        list.forEach { item ->
            arr.put(JSONObject().apply {
                put("taskId", item.taskId)
                put("status", item.status)
                put("result", item.result)
                put("error", item.error)
            })
        }
        prefs.edit().putString("items", arr.toString()).apply()
    }
}