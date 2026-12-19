package io.tarssecureguard.companion.data

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** 用 Android Keystore 的 AES-GCM 密钥加密网关地址与令牌，密文写入私有 SharedPreferences。 */
class SecureStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("tsg_secure", Context.MODE_PRIVATE)

    fun save(config: GatewayConfig) {
        val key = getOrCreateKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val plain = JSONObject().apply {
            put("baseUrl", config.baseUrl)
            put("token", config.token)
            put("name", config.name)
            put("skills", org.json.JSONArray(config.skills))
            put("intervalSec", config.intervalSec)
        }.toString().toByteArray(Charsets.UTF_8)
        val ct = cipher.doFinal(plain)
        prefs.edit()
            .putString("iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
            .putString("ct", Base64.encodeToString(ct, Base64.NO_WRAP))
            .apply()
    }

    fun load(): GatewayConfig? {
        val iv = prefs.getString("iv", null) ?: return null
        val ct = prefs.getString("ct", null) ?: return null
        return try {
            val key = getOrCreateKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)))
            val obj = JSONObject(String(cipher.doFinal(Base64.decode(ct, Base64.NO_WRAP)), Charsets.UTF_8))
            val arr = obj.optJSONArray("skills")
            val skills = mutableListOf<String>()
            if (arr != null) for (i in 0 until arr.length()) skills.add(arr.optString(i))
            GatewayConfig(
                baseUrl = obj.optString("baseUrl"),
                token = obj.optString("token"),
                name = obj.optString("name", "Android 手机节点"),
                skills = skills.ifEmpty { listOf("android.echo") },
                intervalSec = obj.optInt("intervalSec", 15).coerceIn(10, 120),
            )
        } catch (e: Exception) {
            null
        }
    }

    fun clear() {
        prefs.edit().clear().apply()
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    companion object {
        private const val ALIAS = "tsg_gateway_config_v1"
    }
}