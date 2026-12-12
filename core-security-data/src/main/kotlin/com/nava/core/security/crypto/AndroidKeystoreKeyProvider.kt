package com.nava.core.security.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.GeneralSecurityException
import java.security.InvalidAlgorithmParameterException
import java.security.KeyStore
import java.security.ProviderException
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * Production [CryptoKeyProvider] backed by Android Keystore (API 31+).
 *
 * Every key attempts hardware StrongBox provisioning first and falls back cleanly to TEE
 * when StrongBox is unavailable or unsupported for the requested algorithm/constraints.
 *
 * Opaque [SecretKey] handles and the loaded [KeyStore] handle are cached in memory to avoid
 * repeated synchronous Keystore Binder IPCs while keeping raw key material inside hardware.
 */
class AndroidKeystoreKeyProvider internal constructor(
    private val keyStoreLoader: () -> KeyStore,
    private val dbMasterKeyGenerator: ((KeyStore) -> SecretKey)? = null,
    private val blindIndexKeyGenerator: (() -> SecretKey)? = null,
    private val vaultBiometricKeyGenerator: (() -> SecretKey)? = null,
    private val sealKeyGenerator: ((String) -> SecretKey)? = null
) : CryptoKeyProvider, RuleSealKeyStore {

    constructor() : this(keyStoreLoader = ::loadAndroidKeyStore)

    private val keyLock = Any()

    @Volatile
    private var cachedKeyStore: KeyStore? = null

    @Volatile
    private var cachedDbMasterKey: SecretKey? = null

    @Volatile
    private var cachedBlindIndexKey: SecretKey? = null

    @Volatile
    private var cachedVaultBiometricKey: SecretKey? = null

    private val cachedSealKeys = ConcurrentHashMap<String, SecretKey>()

    @Volatile
    private var legacySealsRetiredCached: Boolean = false

    override fun getOrCreateDbMasterKey(): SecretKey {
        cachedDbMasterKey?.let { return it }
        return synchronized(keyLock) {
            cachedDbMasterKey?.let { return@synchronized it }
            try {
                val keyStore = getOrLoadKeyStoreLocked()
                if (keyStore.containsAlias(KeyAliases.DB_MASTER_KEY)) {
                    val existing = keyStore.getKey(KeyAliases.DB_MASTER_KEY, null) as? SecretKey
                    if (existing != null) {
                        cachedDbMasterKey = existing
                        return@synchronized existing
                    }
                }

                val generated = dbMasterKeyGenerator?.invoke(keyStore)
                    ?: generateDbMasterKeyLocked(keyStore)
                cachedDbMasterKey = generated
                generated
            } catch (e: Throwable) {
                if (KeyUnavailability.isPermanentKeyLoss(e)) {
                    clearCachedKeyLocked(KeyAliases.DB_MASTER_KEY)
                }
                throw e
            }
        }
    }

    override fun getOrCreateBlindIndexKey(): SecretKey {
        cachedBlindIndexKey?.let { return it }
        return synchronized(keyLock) {
            cachedBlindIndexKey?.let { return@synchronized it }
            val key = getOrCreateKeyLocked(
                alias = KeyAliases.BLIND_INDEX_KEY
            ) {
                blindIndexKeyGenerator?.invoke() ?: generateWithStrongBoxFallback(
                    KeyProperties.KEY_ALGORITHM_HMAC_SHA256
                ) { strongBox ->
                    KeyGenParameterSpec.Builder(
                        KeyAliases.BLIND_INDEX_KEY,
                        KeyProperties.PURPOSE_SIGN
                    )
                        .setKeySize(HMAC_KEY_SIZE_BITS)
                        .setIsStrongBoxBacked(strongBox)
                        .build()
                }
            }
            cachedBlindIndexKey = key
            key
        }
    }

    override fun getOrCreateVaultBiometricKey(): SecretKey {
        cachedVaultBiometricKey?.let { return it }
        return synchronized(keyLock) {
            cachedVaultBiometricKey?.let { return@synchronized it }
            val key = getOrCreateKeyLocked(
                alias = KeyAliases.VAULT_BIOMETRIC_KEY
            ) {
                vaultBiometricKeyGenerator?.invoke() ?: generateWithStrongBoxFallback(
                    KeyProperties.KEY_ALGORITHM_AES
                ) { strongBox ->
                    KeyGenParameterSpec.Builder(
                        KeyAliases.VAULT_BIOMETRIC_KEY,
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                    )
                        .setKeySize(AES_KEY_SIZE_BITS)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setRandomizedEncryptionRequired(true)
                        .setUserAuthenticationRequired(true)
                        .setUserAuthenticationParameters(
                            AUTH_VALIDITY_PER_USE_SECONDS,
                            KeyProperties.AUTH_BIOMETRIC_STRONG
                        )
                        .setInvalidatedByBiometricEnrollment(true)
                        .setIsStrongBoxBacked(strongBox)
                        .build()
                }
            }
            cachedVaultBiometricKey = key
            key
        }
    }

    override fun createFreshSealKey(alias: String): SecretKey {
        require(alias.startsWith(RULE_SEAL_ALIAS_PREFIX)) { "Unexpected rule seal key alias" }
        return synchronized(keyLock) {
            cachedSealKeys.remove(alias)
            val keyStore = getOrLoadKeyStoreLocked()
            deleteAliasQuietly(keyStore, alias)
            val generated = sealKeyGenerator?.invoke(alias)
                ?: generateWithStrongBoxFallback(KeyProperties.KEY_ALGORITHM_HMAC_SHA256) { strongBox ->
                    buildRuleSealKeySpec(alias, strongBox)
                }
            cachedSealKeys[alias] = generated
            generated
        }
    }

    override fun findSealKey(alias: String): SecretKey? {
        if (!alias.startsWith(RULE_SEAL_ALIAS_PREFIX)) return null
        cachedSealKeys[alias]?.let { return it }
        return synchronized(keyLock) {
            cachedSealKeys[alias]?.let { return@synchronized it }
            try {
                val existing = getOrLoadKeyStoreLocked().getKey(alias, null) as? SecretKey
                if (existing != null) {
                    cachedSealKeys[alias] = existing
                }
                existing
            } catch (e: Throwable) {
                if (KeyUnavailability.isPermanentKeyLoss(e)) {
                    clearCachedKeyLocked(alias)
                }
                throw e
            }
        }
    }

    override fun deleteSealKey(alias: String) {
        require(alias.startsWith(RULE_SEAL_ALIAS_PREFIX)) { "Unexpected rule seal key alias" }
        synchronized(keyLock) {
            cachedSealKeys.remove(alias)
            val keyStore = getOrLoadKeyStoreLocked()
            if (keyStore.containsAlias(alias)) {
                // Propagate failures: a seal key that survives a revoke would allow rollback.
                keyStore.deleteEntry(alias)
            }
        }
    }

    override fun areLegacySealsRetired(): Boolean {
        if (legacySealsRetiredCached) return true
        return synchronized(keyLock) {
            if (legacySealsRetiredCached) return@synchronized true
            val retired = getOrLoadKeyStoreLocked().containsAlias(LEGACY_SEALS_RETIRED_MARKER_ALIAS)
            if (retired) {
                legacySealsRetiredCached = true
            }
            retired
        }
    }

    override fun retireLegacySeals() {
        if (legacySealsRetiredCached) return
        synchronized(keyLock) {
            if (legacySealsRetiredCached) return@synchronized
            val keyStore = getOrLoadKeyStoreLocked()
            if (!keyStore.containsAlias(LEGACY_SEALS_RETIRED_MARKER_ALIAS)) {
                sealKeyGenerator?.invoke(LEGACY_SEALS_RETIRED_MARKER_ALIAS)
                    ?: generateWithStrongBoxFallback(KeyProperties.KEY_ALGORITHM_HMAC_SHA256) { strongBox ->
                        buildRuleSealKeySpec(LEGACY_SEALS_RETIRED_MARKER_ALIAS, strongBox)
                    }
            }
            legacySealsRetiredCached = true
        }
    }

    /**
     * Evicts the cached opaque handle for [alias] and resets the cached [KeyStore] reference so
     * subsequent lookups re-query Android Keystore (for example after permanent key invalidation).
     */
    fun invalidateCachedKey(alias: String) {
        synchronized(keyLock) {
            clearCachedKeyLocked(alias)
        }
    }

    /**
     * Evicts all cached opaque key handles and resets the cached [KeyStore] reference.
     */
    fun invalidateAllCachedKeys() {
        synchronized(keyLock) {
            cachedDbMasterKey = null
            cachedBlindIndexKey = null
            cachedVaultBiometricKey = null
            cachedSealKeys.clear()
            legacySealsRetiredCached = false
            cachedKeyStore = null
        }
    }

    /**
     * Rule seal keys must verify while the device is locked (unattended routines), so they require
     * neither user authentication nor an unlocked device; their protection is that they live in
     * Keystore, outside the app's rollback-able database files.
     */
    private fun buildRuleSealKeySpec(alias: String, strongBox: Boolean): KeyGenParameterSpec {
        return KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setKeySize(HMAC_KEY_SIZE_BITS)
            .setIsStrongBoxBacked(strongBox)
            .build()
    }

    override fun isStrongBoxBacked(alias: String): Boolean {
        if (alias.isBlank()) return false
        return synchronized(keyLock) {
            try {
                val keyStore = getOrLoadKeyStoreLocked()
                val secretKey = keyStore.getKey(alias, null) as? SecretKey ?: return@synchronized false
                val factory = SecretKeyFactory.getInstance(secretKey.algorithm, ANDROID_KEYSTORE)
                val keyInfo = factory.getKeySpec(secretKey, KeyInfo::class.java) as? KeyInfo
                    ?: return@synchronized false
                keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
            } catch (_: GeneralSecurityException) {
                false
            } catch (_: ProviderException) {
                false
            }
        }
    }

    private fun generateDbMasterKeyLocked(keyStore: KeyStore): SecretKey {
        val fallbackTiers = listOf(
            true to true,   // 1) StrongBox=true, unlockedDeviceRequired=true
            false to true,  // 2) StrongBox=false (TEE), unlockedDeviceRequired=true
            false to false  // 3) StrongBox=false (TEE), unlockedDeviceRequired=false
        )

        var lastFailure: Exception? = null
        for ((strongBox, unlockedRequired) in fallbackTiers) {
            try {
                val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
                generator.init(buildDbMasterKeySpec(strongBox, unlockedRequired))
                val key = generator.generateKey()
                if (verifyAesKeyUsable(key)) {
                    return key
                } else {
                    deleteAliasQuietly(keyStore, KeyAliases.DB_MASTER_KEY)
                }
            } catch (e: Exception) {
                deleteAliasQuietly(keyStore, KeyAliases.DB_MASTER_KEY)
                lastFailure = e
            }
        }

        throw lastFailure ?: GeneralSecurityException(
            "Failed to provision usable DB master key across all hardware and unlock tiers"
        )
    }

    private fun getOrCreateKeyLocked(
        alias: String,
        generator: () -> SecretKey
    ): SecretKey {
        return try {
            val keyStore = getOrLoadKeyStoreLocked()
            if (keyStore.containsAlias(alias)) {
                val existing = keyStore.getKey(alias, null) as? SecretKey
                if (existing != null) {
                    return existing
                }
            }
            generator()
        } catch (e: Throwable) {
            if (KeyUnavailability.isPermanentKeyLoss(e)) {
                clearCachedKeyLocked(alias)
            }
            throw e
        }
    }

    private fun clearCachedKeyLocked(alias: String) {
        when {
            alias == KeyAliases.DB_MASTER_KEY -> cachedDbMasterKey = null
            alias == KeyAliases.BLIND_INDEX_KEY -> cachedBlindIndexKey = null
            alias == KeyAliases.VAULT_BIOMETRIC_KEY -> cachedVaultBiometricKey = null
            alias.startsWith(RULE_SEAL_ALIAS_PREFIX) -> cachedSealKeys.remove(alias)
        }
        cachedKeyStore = null
    }

    private fun getOrLoadKeyStoreLocked(): KeyStore {
        cachedKeyStore?.let { return it }
        val loaded = keyStoreLoader()
        cachedKeyStore = loaded
        return loaded
    }

    private fun generateWithStrongBoxFallback(
        algorithm: String,
        specFactory: (strongBox: Boolean) -> KeyGenParameterSpec
    ): SecretKey {
        return try {
            val generator = KeyGenerator.getInstance(algorithm, ANDROID_KEYSTORE)
            generator.init(specFactory(true))
            generator.generateKey()
        } catch (_: StrongBoxUnavailableException) {
            generateTeeKey(algorithm, specFactory)
        } catch (_: InvalidAlgorithmParameterException) {
            generateTeeKey(algorithm, specFactory)
        } catch (_: ProviderException) {
            generateTeeKey(algorithm, specFactory)
        }
    }

    private fun generateTeeKey(
        algorithm: String,
        specFactory: (strongBox: Boolean) -> KeyGenParameterSpec
    ): SecretKey {
        val generator = KeyGenerator.getInstance(algorithm, ANDROID_KEYSTORE)
        generator.init(specFactory(false))
        return generator.generateKey()
    }

    private fun buildDbMasterKeySpec(
        strongBox: Boolean,
        unlockedRequired: Boolean
    ): KeyGenParameterSpec {
        return KeyGenParameterSpec.Builder(
            KeyAliases.DB_MASTER_KEY,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setKeySize(AES_KEY_SIZE_BITS)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUnlockedDeviceRequired(unlockedRequired)
            .setIsStrongBoxBacked(strongBox)
            .build()
    }

    private fun verifyAesKeyUsable(key: SecretKey): Boolean {
        return try {
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            true
        } catch (_: GeneralSecurityException) {
            false
        } catch (_: ProviderException) {
            false
        } catch (_: Exception) {
            false
        }
    }

    private fun deleteAliasQuietly(keyStore: KeyStore, alias: String) {
        try {
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
            }
        } catch (_: Exception) {
            // Ignored
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val AES_KEY_SIZE_BITS = 256
        private const val HMAC_KEY_SIZE_BITS = 256
        private const val AUTH_VALIDITY_PER_USE_SECONDS = 0
        private const val RULE_SEAL_ALIAS_PREFIX: String = RuleSealKeyStore.ALIAS_PREFIX
        private const val LEGACY_SEALS_RETIRED_MARKER_ALIAS: String =
            "nava_rule_seal_legacy_retired_v1"

        private fun loadAndroidKeyStore(): KeyStore {
            return KeyStore.getInstance(ANDROID_KEYSTORE).apply {
                load(null)
            }
        }
    }
}
