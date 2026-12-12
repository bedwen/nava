package com.nava.core.security.crypto

import com.nava.core.security.storage.EncryptedSqliteStore
import com.nava.core.security.storage.EncryptedTableSchema
import com.nava.core.security.testing.InMemoryRowStorage
import com.nava.core.security.testing.InMemorySoftwareKeyProvider
import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyStore
import java.security.KeyStoreSpi
import java.security.cert.Certificate
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.Callable
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AndroidKeystoreKeyProviderCachingTest {

    private class CountingKeyStoreHarness(
        private val simulatedIpcNanos: Long = 0L
    ) {
        val entries = ConcurrentHashMap<String, SecretKey>()
        val loadCalls = AtomicInteger(0)
        val containsAliasCalls = AtomicInteger(0)
        val getKeyCalls = AtomicInteger(0)
        val deleteEntryCalls = AtomicInteger(0)

        fun totalLookupIpcs(): Int = loadCalls.get() + containsAliasCalls.get() + getKeyCalls.get()

        fun resetCounters() {
            loadCalls.set(0)
            containsAliasCalls.set(0)
            getKeyCalls.set(0)
            deleteEntryCalls.set(0)
        }

        private fun simulateIpcDelay() {
            if (simulatedIpcNanos <= 0L) return
            val deadline = System.nanoTime() + simulatedIpcNanos
            while (System.nanoTime() < deadline) {
                Thread.onSpinWait()
            }
        }

        fun loadKeyStore(): KeyStore {
            val spi = object : KeyStoreSpi() {
                override fun engineGetKey(alias: String, password: CharArray?): Key? {
                    getKeyCalls.incrementAndGet()
                    simulateIpcDelay()
                    return entries[alias]
                }

                override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
                override fun engineGetCertificate(alias: String): Certificate? = null
                override fun engineGetCreationDate(alias: String): Date? = null
                override fun engineSetKeyEntry(
                    alias: String,
                    key: Key,
                    password: CharArray?,
                    chain: Array<Certificate>?
                ) {
                    if (key is SecretKey) entries[alias] = key
                }

                override fun engineSetKeyEntry(
                    alias: String,
                    key: ByteArray,
                    chain: Array<Certificate>?
                ) = Unit

                override fun engineSetCertificateEntry(alias: String, cert: Certificate) = Unit
                override fun engineDeleteEntry(alias: String) {
                    deleteEntryCalls.incrementAndGet()
                    simulateIpcDelay()
                    entries.remove(alias)
                }

                override fun engineAliases(): Enumeration<String> =
                    Collections.enumeration(entries.keys)

                override fun engineContainsAlias(alias: String): Boolean {
                    containsAliasCalls.incrementAndGet()
                    simulateIpcDelay()
                    return entries.containsKey(alias)
                }

                override fun engineSize(): Int = entries.size
                override fun engineIsKeyEntry(alias: String): Boolean = entries.containsKey(alias)
                override fun engineIsCertificateEntry(alias: String): Boolean = false
                override fun engineGetCertificateAlias(cert: Certificate): String? = null
                override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit
                override fun engineLoad(stream: InputStream?, password: CharArray?) {
                    loadCalls.incrementAndGet()
                    simulateIpcDelay()
                }
            }
            return object : KeyStore(spi, null, "AndroidKeyStore") {}.apply { load(null) }
        }
    }

    private fun generateHmacKey(): SecretKey {
        val gen = KeyGenerator.getInstance("HmacSHA256")
        gen.init(256)
        return gen.generateKey()
    }

    private fun generateAesKey(): SecretKey {
        val gen = KeyGenerator.getInstance("AES")
        gen.init(256)
        return gen.generateKey()
    }

    private fun createSeededHarness(simulatedIpcNanos: Long = 0L): CountingKeyStoreHarness {
        val seed = InMemorySoftwareKeyProvider()
        return CountingKeyStoreHarness(simulatedIpcNanos).apply {
            entries[KeyAliases.DB_MASTER_KEY] = seed.getOrCreateDbMasterKey()
            entries[KeyAliases.BLIND_INDEX_KEY] = seed.getOrCreateBlindIndexKey()
            entries[KeyAliases.VAULT_BIOMETRIC_KEY] = seed.getOrCreateVaultBiometricKey()
        }
    }

    private fun createProvider(harness: CountingKeyStoreHarness): AndroidKeystoreKeyProvider {
        return AndroidKeystoreKeyProvider(
            keyStoreLoader = harness::loadKeyStore,
            dbMasterKeyGenerator = {
                generateAesKey().also { harness.entries[KeyAliases.DB_MASTER_KEY] = it }
            },
            blindIndexKeyGenerator = {
                generateHmacKey().also { harness.entries[KeyAliases.BLIND_INDEX_KEY] = it }
            },
            vaultBiometricKeyGenerator = {
                generateAesKey().also { harness.entries[KeyAliases.VAULT_BIOMETRIC_KEY] = it }
            },
            sealKeyGenerator = { alias ->
                generateHmacKey().also { harness.entries[alias] = it }
            }
        )
    }

    @Test
    fun primaryKeysAreCachedAcrossRepeatedAndConcurrentCalls() {
        val harness = createSeededHarness()
        val provider = createProvider(harness)

        val threadCount = 16
        val pool = Executors.newFixedThreadPool(threadCount)
        try {
            val startLatch = CountDownLatch(1)
            val tasks = (0 until threadCount).map {
                Callable {
                    startLatch.await(5, TimeUnit.SECONDS)
                    Triple(
                        provider.getOrCreateDbMasterKey(),
                        provider.getOrCreateBlindIndexKey(),
                        provider.getOrCreateVaultBiometricKey()
                    )
                }
            }
            val futures = tasks.map { pool.submit(it) }
            startLatch.countDown()
            val results = futures.map { it.get(10, TimeUnit.SECONDS) }

            val first = results.first()
            for (res in results) {
                assertSame(first.first, res.first)
                assertSame(first.second, res.second)
                assertSame(first.third, res.third)
            }

            // Cold start: KeyStore loaded once, each of the 3 aliases checked and fetched once.
            assertEquals(1, harness.loadCalls.get())
            assertEquals(3, harness.containsAliasCalls.get())
            assertEquals(3, harness.getKeyCalls.get())

            // Warm reads: zero Keystore IPCs across 200 repeated calls per key.
            harness.resetCounters()
            repeat(200) {
                assertSame(first.first, provider.getOrCreateDbMasterKey())
                assertSame(first.second, provider.getOrCreateBlindIndexKey())
                assertSame(first.third, provider.getOrCreateVaultBiometricKey())
            }
            assertEquals(0, harness.loadCalls.get())
            assertEquals(0, harness.containsAliasCalls.get())
            assertEquals(0, harness.getKeyCalls.get())
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun sealKeyMutationsAndLegacyRetirementStayConsistentWithCache() {
        val harness = createSeededHarness()
        val provider = createProvider(harness)
        val alias = "${RuleSealKeyStore.ALIAS_PREFIX}routine_1"

        // Creating a fresh seal key populates the cache.
        val firstKey = provider.createFreshSealKey(alias)
        harness.resetCounters()
        assertSame(firstKey, provider.findSealKey(alias))
        assertEquals(0, harness.totalLookupIpcs())

        // Deleting the seal key immediately evicts the cached handle and removes it from KeyStore.
        provider.deleteSealKey(alias)
        assertEquals(1, harness.deleteEntryCalls.get())
        assertNull(provider.findSealKey(alias))

        // Creating a second seal key under the same alias replaces the handle.
        val secondKey = provider.createFreshSealKey(alias)
        assertNotSame(firstKey, secondKey)
        harness.resetCounters()
        assertSame(secondKey, provider.findSealKey(alias))
        assertEquals(0, harness.totalLookupIpcs())

        // Legacy seal retirement caches true once retired.
        assertFalse(provider.areLegacySealsRetired())
        provider.retireLegacySeals()
        harness.resetCounters()
        assertTrue(provider.areLegacySealsRetired())
        provider.retireLegacySeals()
        assertEquals(0, harness.totalLookupIpcs())
    }

    @Test
    fun invalidateCachedKeyEvictsStaleHandleAndRequeriesKeyStore() {
        val harness = createSeededHarness()
        val provider = createProvider(harness)

        val initialKey = provider.getOrCreateDbMasterKey()
        assertEquals(1, harness.loadCalls.get())
        assertEquals(1, harness.getKeyCalls.get())

        // Rotate underlying KeyStore entry and invalidate cached handle.
        val replacementKey = generateAesKey()
        harness.entries[KeyAliases.DB_MASTER_KEY] = replacementKey
        provider.invalidateCachedKey(KeyAliases.DB_MASTER_KEY)

        val refreshedKey = provider.getOrCreateDbMasterKey()
        assertSame(replacementKey, refreshedKey)
        assertNotSame(initialKey, refreshedKey)
        assertEquals(2, harness.loadCalls.get())
        assertEquals(2, harness.getKeyCalls.get())

        // invalidateAllCachedKeys clears all handles.
        val replacementBlind = generateHmacKey()
        harness.entries[KeyAliases.BLIND_INDEX_KEY] = replacementBlind
        provider.invalidateAllCachedKeys()
        assertSame(replacementBlind, provider.getOrCreateBlindIndexKey())
        assertNotNull(provider.getOrCreateVaultBiometricKey())
    }

    @Test
    fun benchmark200RowAuditScanBeforeAndAfterCachingAndHoisting() = runTest {
        val simulatedIpcNanos = 100_000L // 0.1 ms per Keystore Binder IPC
        val rowCount = 200
        val table = EncryptedTableSchema.TABLE_AUDIT_LOGS

        // Populate 200 rows using a shared storage and key material.
        val harness = createSeededHarness(simulatedIpcNanos)
        val cachedProvider = createProvider(harness)
        val storage = InMemoryRowStorage()
        val store = EncryptedSqliteStore(
            storage = storage,
            keyProvider = cachedProvider,
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )
        val hmac = store.computeStructuredBlindIndex("audit_target", "benchmark")
        for (i in 1..rowCount) {
            store.insertEncrypted(
                tableName = table,
                lookupHmac = hmac,
                plaintext = "benchmark-audit-row-$i".toByteArray(Charsets.UTF_8),
                epochSec = 10_000L + i
            )
        }

        // Baseline simulation ("before"): uncached provider (3 IPCs per lookup) + per-row lookup (200 lookups = 600 IPCs).
        val uncachedProviderCalls = AtomicInteger(0)
        val uncachedKeyProvider = object : CryptoKeyProvider {
            override fun getOrCreateDbMasterKey(): SecretKey {
                uncachedProviderCalls.incrementAndGet()
                val ks = harness.loadKeyStore()
                assertTrue(ks.containsAlias(KeyAliases.DB_MASTER_KEY))
                return ks.getKey(KeyAliases.DB_MASTER_KEY, null) as SecretKey
            }

            override fun getOrCreateBlindIndexKey(): SecretKey =
                cachedProvider.getOrCreateBlindIndexKey()

            override fun getOrCreateVaultBiometricKey(): SecretKey =
                cachedProvider.getOrCreateVaultBiometricKey()

            override fun isStrongBoxBacked(alias: String): Boolean = false
        }
        val baselineStore = EncryptedSqliteStore(
            storage = storage,
            keyProvider = uncachedKeyProvider,
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )

        harness.resetCounters()
        val baselineStartNs = System.nanoTime()
        for (raw in storage.listRecent(table, rowCount)) {
            val plaintext = baselineStore.decryptColumn(
                tableName = table,
                rowId = raw.rowId,
                columnName = EncryptedTableSchema.COL_PAYLOAD_BLOB,
                blob = raw.payloadBlob
            )
            plaintext.fill(0)
        }
        val baselineDurationNs = System.nanoTime() - baselineStartNs
        val baselineStoreLookups = uncachedProviderCalls.get()
        val baselineKeystoreIpcs = harness.totalLookupIpcs()

        // After optimization: warm cached provider + hoisted batch lookup in EncryptedSqliteStore.
        val countingWarmProvider = object : CryptoKeyProvider by cachedProvider {
            val calls = AtomicInteger(0)
            override fun getOrCreateDbMasterKey(): SecretKey {
                calls.incrementAndGet()
                return cachedProvider.getOrCreateDbMasterKey()
            }
        }
        val optimizedStore = EncryptedSqliteStore(
            storage = storage,
            keyProvider = countingWarmProvider,
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )

        harness.resetCounters()
        val optimizedStartNs = System.nanoTime()
        val decrypted = optimizedStore.listRecentDecrypted(table, limit = rowCount)
        val optimizedDurationNs = System.nanoTime() - optimizedStartNs
        val optimizedStoreLookups = countingWarmProvider.calls.get()
        val optimizedKeystoreIpcs = harness.totalLookupIpcs()
        decrypted.forEach { it.zeroize() }

        println(
            "BENCHMARK 200-row audit_logs scan: " +
                "before=[storeLookups=$baselineStoreLookups, keystoreIpcs=$baselineKeystoreIpcs, " +
                "durationMs=${baselineDurationNs / 1_000_000.0}], " +
                "after=[storeLookups=$optimizedStoreLookups, keystoreIpcs=$optimizedKeystoreIpcs, " +
                "durationMs=${optimizedDurationNs / 1_000_000.0}]"
        )

        assertEquals(rowCount, decrypted.size)
        assertEquals(rowCount, baselineStoreLookups)
        assertEquals(rowCount * 3, baselineKeystoreIpcs)
        assertEquals(1, optimizedStoreLookups)
        assertEquals(0, optimizedKeystoreIpcs)
        assertTrue(
            "Optimized scan (${optimizedDurationNs}ns) should be faster than baseline (${baselineDurationNs}ns)",
            optimizedDurationNs < baselineDurationNs
        )
    }
}
