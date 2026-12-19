package io.tarssecureguard.companion.data

import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

class TsgHttpException(val code: Int, message: String) : Exception(message)

data class HeartbeatResult(val pending: Int, val running: Int, val serverTime: String)

class TsgApi(private val baseUrl: String, private val token: String) {

    fun health(): JSONObject = request("GET", "/health", null)

    fun heartbeat(name: String, skills: List<String>, metadata: String): HeartbeatResult {
        val body = JSONObject().apply {
            put("name", name)
            put("metadata", metadata)
            put("skills", JSONArray(skills))
        }
        val obj = request("POST", "/api/collab/client/heartbeat", body)
        return HeartbeatResult(
            pending = obj.optInt("pending", 0),
            running = obj.optInt("running", 0),
            serverTime = obj.optString("serverTime", ""),
        )
    }

    fun inbox(): List<TaskSummary> {
        val obj = request("GET", "/api/collab/client/inbox", null)
        val arr = obj.optJSONArray("tasks") ?: return emptyList()
        val out = ArrayList<TaskSummary>(arr.length())
        for (i in 0 until arr.length()) {
            val t = arr.optJSONObject(i) ?: continue
            out.add(parseTask(t))
        }
        return out
    }

    fun claim(taskId: String): TaskSummary? {
        val obj = request("POST", "/api/collab/client/claim", JSONObject().put("taskId", taskId))
        if (obj.isNull("task")) return null
        val t = obj.optJSONObject("task") ?: return null
        return parseTask(t)
    }

    fun result(taskId: String, status: String, result: String, error: String) {
        val body = JSONObject().apply {
            put("taskId", taskId)
            put("status", status)
            put("result", result)
            put("error", error)
        }
        request("POST", "/api/collab/client/result", body)
    }

    private fun parseTask(o: JSONObject): TaskSummary {
        val payloadVal = o.opt("payload")
        val payload = if (payloadVal == null || payloadVal == JSONObject.NULL) "" else payloadVal.toString()
        return TaskSummary(
            id = o.optString("id"),
            from = o.optString("from"),
            to = o.optString("to"),
            skill = o.optString("skill"),
            intent = o.optString("intent"),
            status = o.optString("status"),
            payload = payload,
            createdAt = o.optString("createdAt"),
        )
    }

    private fun request(method: String, path: String, body: JSONObject?): JSONObject {
        val conn = (URL(baseUrl.trimEnd('/') + path).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 5000
            readTimeout = 12000
            useCaches = false
            setRequestProperty("Accept", "application/json")
            setRequestProperty("User-Agent", "TarsSecureGuard-Android/5.5.99")
            if (token.isNotBlank()) setRequestProperty("X-TSG-Collab-Token", token)
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
        }
        try {
            if (body != null) {
                conn.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() } ?: ""
            if (code !in 200..299) {
                val msg = try {
                    JSONObject(text).optString("error", "HTTP $code")
                } catch (e: Exception) {
                    "HTTP $code"
                }
                throw TsgHttpException(code, msg)
            }
            if (text.isBlank()) return JSONObject()
            return JSONObject(text)
        } finally {
            conn.disconnect()
        }
    }
}