package io.tarssecureguard.companion.data

import java.net.URI

data class GatewayConfig(
    val baseUrl: String,
    val token: String,
    val name: String = "Android 手机节点",
    val skills: List<String> = listOf("android.echo", "android.notify", "android.bridge"),
    val intervalSec: Int = 15,
)

data class TaskSummary(
    val id: String,
    val from: String,
    val to: String,
    val skill: String,
    val intent: String,
    val status: String,
    val payload: String = "",
    val createdAt: String = "",
)

data class BeaconInfo(
    val nodeId: String,
    val agentId: String,
    val endpoint: String,
    val address: String,
    val level: Int,
)

object GatewayUrl {
    /** 规范化网关基地址；http 只允许本机/局域网，公网必须 https。 */
    fun normalize(raw: String): Result<String> {
        val text = raw.trim().trimEnd('/')
        if (text.isEmpty()) return Result.failure(IllegalArgumentException("网关地址不能为空"))
        val uri = try {
            URI(text)
        } catch (e: Exception) {
            return Result.failure(IllegalArgumentException("网关地址不是合法 URL"))
        }
        val scheme = (uri.scheme ?: "").lowercase()
        if (scheme != "http" && scheme != "https") {
            return Result.failure(IllegalArgumentException("只支持 http:// 或 https://"))
        }
        val host = uri.host ?: return Result.failure(IllegalArgumentException("网关地址缺少主机名"))
        if (uri.rawUserInfo != null) return Result.failure(IllegalArgumentException("网关地址不能包含用户名或密码"))
        if (uri.query != null || uri.fragment != null) return Result.failure(IllegalArgumentException("网关地址不能带查询参数或 #"))
        val path = uri.rawPath ?: ""
        if (path.isNotEmpty() && path != "/") return Result.failure(IllegalArgumentException("请填网关根地址（不要带 /api 等路径）"))
        if (scheme == "http" && !isLocalOrPrivate(host)) {
            return Result.failure(IllegalArgumentException("明文 HTTP 只允许本机或局域网地址；公网请使用 HTTPS"))
        }
        val authority = uri.rawAuthority ?: return Result.failure(IllegalArgumentException("网关地址缺少主机"))
        return Result.success("$scheme://$authority")
    }

    fun isLocalOrPrivate(host: String): Boolean {
        val h = host.lowercase().trim('[', ']')
        if (h == "localhost" || h.endsWith(".local") || h.endsWith(".lan")) return true
        if (h == "::1") return true
        if (h.contains(':')) {
            // ULA / link-local IPv6 (fc00::/7, fe80::/10)
            return h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe8") || h.startsWith("fe9") || h.startsWith("fea") || h.startsWith("feb")
        }
        val p = h.split('.')
        if (p.size != 4) return false
        val n = p.map { it.toIntOrNull() ?: return false }
        if (n.any { it < 0 || it > 255 }) return false
        return n[0] == 10 || n[0] == 127 ||
            (n[0] == 192 && n[1] == 168) ||
            (n[0] == 172 && n[1] in 16..31) ||
            (n[0] == 169 && n[1] == 254)
    }
}

object Skills {
    val all = listOf("android.echo", "android.notify", "android.bridge")

    fun executable(taskSkill: String, enabled: List<String>): Boolean {
        return taskSkill.isNotBlank() && all.contains(taskSkill) && enabled.contains(taskSkill)
    }
}

object TokenMask {
    fun mask(token: String): String {
        if (token.length <= 10) return "••••"
        return token.take(6) + "…" + token.takeLast(4)
    }
}