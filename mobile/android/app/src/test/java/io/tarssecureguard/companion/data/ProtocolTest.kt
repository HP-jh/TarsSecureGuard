package io.tarssecureguard.companion.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProtocolTest {
    @Test
    fun normalizesGatewayUrl() {
        assertEquals("http://192.168.1.20:18889", GatewayUrl.normalize("  http://192.168.1.20:18889/ ").getOrThrow())
        assertEquals("https://tsg.example.com", GatewayUrl.normalize("https://tsg.example.com/").getOrThrow())
        assertEquals("http://127.0.0.1:18889", GatewayUrl.normalize("http://127.0.0.1:18889").getOrThrow())
    }

    @Test
    fun rejectsUnsafeUrls() {
        assertTrue(GatewayUrl.normalize("http://example.com").isFailure)
        assertTrue(GatewayUrl.normalize("ftp://192.168.1.2").isFailure)
        assertTrue(GatewayUrl.normalize("http://192.168.1.2/api").isFailure)
        assertTrue(GatewayUrl.normalize("http://user:pass@192.168.1.2").isFailure)
        assertTrue(GatewayUrl.normalize("http://192.168.1.2?x=1").isFailure)
        assertTrue(GatewayUrl.normalize("").isFailure)
    }

    @Test
    fun privateHostRules() {
        assertTrue(GatewayUrl.isLocalOrPrivate("192.168.0.8"))
        assertTrue(GatewayUrl.isLocalOrPrivate("10.1.2.3"))
        assertTrue(GatewayUrl.isLocalOrPrivate("172.20.1.1"))
        assertTrue(GatewayUrl.isLocalOrPrivate("tsg.local"))
        assertFalse(GatewayUrl.isLocalOrPrivate("8.8.8.8"))
        assertFalse(GatewayUrl.isLocalOrPrivate("172.32.0.1"))
    }

    @Test
    fun skillExecutionAndMask() {
        assertTrue(Skills.executable("android.echo", listOf("android.echo")))
        assertFalse(Skills.executable("android.notify", listOf("android.echo")))
        assertTrue(Skills.executable("android.bridge", listOf("android.bridge")))
        assertFalse(Skills.executable("android.bridge", listOf("android.echo")))
        assertFalse(Skills.executable("evil.skill", listOf("evil.skill")))
        assertFalse(Skills.executable("", listOf("android.echo")))
        assertEquals("••••", TokenMask.mask("short"))
        assertEquals("tsgcol…abcd", TokenMask.mask("tsgcol_1234567890abcd"))
    }
}