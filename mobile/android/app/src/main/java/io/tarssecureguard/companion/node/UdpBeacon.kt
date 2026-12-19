package io.tarssecureguard.companion.node

import io.tarssecureguard.companion.data.BeaconInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketTimeoutException

object UdpBeacon {
    const val DISCOVERY_PORT = 18891
    const val DISCOVERY_MAGIC = "TSG-DISCOVER/1"

    fun parsePacket(text: String, senderHost: String): BeaconInfo? {
        return try {
            val obj = JSONObject(text)
            if (obj.optString("magic") != DISCOVERY_MAGIC) return null
            val card = obj.optJSONObject("card") ?: return null
            val nodeId = card.optString("nodeId")
            val agentId = card.optString("agentId")
            if (nodeId.isBlank() || agentId.isBlank()) return null
            val endpoint = card.optString("endpoint").trim().trimEnd('/')
            val fallback = if (senderHost.contains(':')) "http://[$senderHost]:18889" else "http://$senderHost:18889"
            BeaconInfo(
                nodeId = nodeId,
                agentId = agentId,
                endpoint = endpoint.ifBlank { fallback },
                address = senderHost,
                level = card.optInt("level", 0),
            )
        } catch (e: Exception) {
            null
        }
    }

    /**
     * 只监听不广播：手机首期不伪造网关签名能力卡，发现后仍由网关管理面完成信任登记。
     * 绑定失败（端口被占用/无网络权限）会抛异常，由界面给出可读提示。
     */
    suspend fun scan(durationMs: Long): List<BeaconInfo> = withContext(Dispatchers.IO) {
        val found = LinkedHashMap<String, BeaconInfo>()
        val socket = DatagramSocket(null)
        try {
            socket.reuseAddress = true
            socket.bind(InetSocketAddress(DISCOVERY_PORT))
            socket.soTimeout = 450
            val buf = ByteArray(16 * 1024)
            val deadline = System.currentTimeMillis() + durationMs
            while (System.currentTimeMillis() < deadline) {
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(pkt)
                } catch (_: SocketTimeoutException) {
                    continue
                }
                val text = String(pkt.data, pkt.offset, pkt.length, Charsets.UTF_8)
                val host = pkt.address?.hostAddress ?: continue
                val info = parsePacket(text, host) ?: continue
                found[info.nodeId] = info
            }
        } finally {
            socket.close()
        }
        found.values.toList()
    }
}