package com.nava.core.security.storage

import com.nava.core.security.crypto.AndroidKeystoreKeyProvider
import com.nava.core.security.crypto.CryptoKeyProvider
import com.nava.core.security.crypto.KeyAliases
import com.nava.core.security.crypto.KeyUnavailability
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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.AEADBadTagException
import javax.crypto.SecretKey
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class EncryptedSqliteStoreKeyLookupTest {

    private class CountingKeyProvider(
        private val delegate: CryptoKeyProvider = InMemorySoftwareKeyProvider()
    ) : CryptoKeyProvider by delegate {
        val dbMasterKeyCalls = AtomicInteger(0)
        val blindIndexKeyCalls = AtomicInteger(0)

        override fun getOrCreateDbMasterKey(): SecretKey {
            dbMasterKeyCalls.incrementAndGet()
            return delegate.getOrCreateDbMasterKey()
        }

        override fun getOrCreateBlindIndexKey(): SecretKey {
            blindIndexKeyCalls.incrementAndGet()
            return delegate.getOrCreateBlindIndexKey()
        }

        fun resetCounts() {
            dbMasterKeyCalls.set(0)
            blindIndexKeyCalls.set(0)
        }
    }

    private class KeyPermanentlyInvalidatedRuntimeException(
        message: String
    ) : RuntimeException(message)

    private class FaultInjectingSecretKey(
        private val delegate: SecretKey,
        private val onUse: () -> Unit
    ) : SecretKey {
        override fun getAlgorithm(): String = delegate.algorithm
        override fun getFormat(): String = delegate.format
        override fun getEncoded(): ByteArray {
            onUse()
            return delegate.encoded
        }
    }

    @Test
    fun batchScansResolveDbMasterKeyOnceFor200RowsAndZeroTimesForEmptyTable() = runTest {
        val storage = InMemoryRowStorage()
        val countingKeys = CountingKeyProvider()
        val store = EncryptedSqliteStore(
            storage = storage,
            keyProvider = countingKeys,
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )
        val table = EncryptedTableSchema.TABLE_AUDIT_LOGS
        val sharedHmac = store.computeStructuredBlindIndex("audit_target", "com.example.app")

        // Empty table scans must invoke getOrCreateDbMasterKey() zero times.
        countingKeys.resetCounts()
        assertTrue(store.listAllDecrypted(table).isEmpty())
        assertEquals(0, countingKeys.dbMasterKeyCalls.get())

        assertTrue(store.listRecentDecrypted(table, limit = 200).isEmpty())
        assertEquals(0, countingKeys.dbMasterKeyCalls.get())

        assertTrue(store.listRecentDecryptedByBlindIndex(table, sharedHmac, limit = 200).isEmpty())
        assertEquals(0, countingKeys.dbMasterKeyCalls.get())

        assertTrue(store.listAllDecryptedSkippingCorrupt(table).isEmpty())
        assertEquals(0, countingKeys.dbMasterKeyCalls.get())

        // Populate 200 encrypted rows.
        for (i in 1..200) {
            store.insertEncrypted(
                tableName = table,
                lookupHmac = sharedHmac,
                plaintext = "audit-entry-$i".toByteArray(Charsets.UTF_8),
                epochSec = 1_000L + i
            )
        }

        // listAllDecrypted -> exactly 1 key lookup for 200 rows.
        countingKeys.resetCounts()
        val allRows = store.listAllDecrypted(table)
        assertEquals(200, allRows.size)
        assertEquals(1, countingKeys.dbMasterKeyCalls.get())
        allRows.forEach { it.zeroize() }

        // listRecentDecrypted -> exactly 1 key lookup for 200 rows.
        countingKeys.resetCounts()
        val recentRows = store.listRecentDecrypted(table, limit = 200)
        assertEquals(200, recentRows.size)
        assertEquals(1, countingKeys.dbMasterKeyCalls.get())
        recentRows.forEach { it.zeroize() }

        // listRecentDecryptedByBlindIndex -> exactly 1 key lookup for 200 rows.
        countingKeys.resetCounts()
        val indexedRows = store.listRecentDecryptedByBlindIndex(table, sharedHmac, limit = 200)
        assertEquals(200, indexedRows.size)
        assertEquals(1, countingKeys.dbMasterKeyCalls.get())
        indexedRows.forEach { it.zeroize() }

        // listAllDecryptedSkippingCorrupt -> exactly 1 key lookup for 200 rows.
        countingKeys.resetCounts()
        val skippedRows = store.listAllDecryptedSkippingCorrupt(table)
        assertEquals(200, skippedRows.size)
        assertEquals(1, countingKeys.dbMasterKeyCalls.get())
        skippedRows.forEach { it.zeroize() }
    }

    @Test
    fun midScanAuthFailurePropagatesInStrictScanAndSkipsInCorruptTolerantScan() = runTest {
        val storage = InMemoryRowStorage()
        val keys = CountingKeyProvider()
        val store = EncryptedSqliteStore(
            storage = storage,
            keyProvider = keys,
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )
        val table = EncryptedTableSchema.TABLE_AUDIT_LOGS
        val hmac = store.computeStructuredBlindIndex("audit_target", "zeroize")

        val rowIds = (1..10).map { i ->
            store.insertEncrypted(
                tableName = table,
                lookupHmac = hmac,
                plaintext = "secret-payload-$i".toByteArray(Charsets.UTF_8),
                epochSec = 100L + i
            )
        }

        // Corrupt row 6 ciphertext so rows 1..5 decrypt first and row 6 fails AEAD tag check.
        val targetRowId = rowIds[5]
        val raw = storage.inspectRawRow(table, targetRowId)!!
        val tampered = raw.payloadBlob.copyOf()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0xFF).toByte()
        storage.replaceRawBlob(table, targetRowId, tampered)

        keys.resetCounts()
        try {
            store.listAllDecrypted(table)
            fail("Expected AEADBadTagException on tampered row")
        } catch (_: AEADBadTagException) {
            // Expected
        }
        assertEquals(1, keys.dbMasterKeyCalls.get())

        // listAllDecryptedSkippingCorrupt skips the single corrupted row and returns the other 9.
        keys.resetCounts()
        val surviving = store.listAllDecryptedSkippingCorrupt(table)
        assertEquals(9, surviving.size)
        assertEquals(1, keys.dbMasterKeyCalls.get())
        surviving.forEach { it.zeroize() }
    }

    @Test
    fun permanentKeyLossInvalidatesCachedHandleInAndroidKeystoreKeyProvider() = runTest {
        val softwareKeys = InMemorySoftwareKeyProvider()
        val loadCount = AtomicInteger(0)
        val getKeyCount = AtomicInteger(0)
        var simulatePermanentLoss = false
        val realMasterKey = softwareKeys.getOrCreateDbMasterKey()
        val faultMasterKey = FaultInjectingSecretKey(realMasterKey) {
            if (simulatePermanentLoss) {
                throw KeyPermanentlyInvalidatedRuntimeException("Key permanently invalidated")
            }
        }
        val keyMap = ConcurrentHashMap<String, SecretKey>().apply {
            put(KeyAliases.DB_MASTER_KEY, faultMasterKey)
            put(KeyAliases.BLIND_INDEX_KEY, softwareKeys.getOrCreateBlindIndexKey())
        }

        val provider = AndroidKeystoreKeyProvider(
            keyStoreLoader = {
                loadCount.incrementAndGet()
                buildMapKeyStore(keyMap, getKeyCount)
            }
        )

        val storage = InMemoryRowStorage()
        val store = EncryptedSqliteStore(
            storage = storage,
            keyProvider = provider,
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )
        val table = EncryptedTableSchema.TABLE_AUDIT_LOGS
        val hmac = store.computeStructuredBlindIndex("audit_target", "invalidation")
        store.insertEncrypted(
            tableName = table,
            lookupHmac = hmac,
            plaintext = "hello".toByteArray(Charsets.UTF_8),
            epochSec = 100L
        )

        // Warm read succeeds from cache without additional Keystore lookups.
        val beforeLoads = loadCount.get()
        val beforeGetKeys = getKeyCount.get()
        val warm = store.listAllDecrypted(table)
        assertEquals(1, warm.size)
        warm.forEach { it.zeroize() }
        assertEquals(beforeLoads, loadCount.get())
        assertEquals(beforeGetKeys, getKeyCount.get())

        // Permanent key loss during decryption must propagate and evict the cached handle.
        simulatePermanentLoss = true
        try {
            store.listAllDecrypted(table)
            fail("Expected permanent key loss to propagate")
        } catch (e: Throwable) {
            assertTrue(KeyUnavailability.isPermanentKeyLoss(e))
        }

        // Next lookup must re-query KeyStore instead of pinning the invalidated handle.
        simulatePermanentLoss = false
        val recovered = store.listAllDecrypted(table)
        assertEquals(1, recovered.size)
        recovered.forEach { it.zeroize() }
        assertEquals(beforeLoads + 1, loadCount.get())
        assertEquals(beforeGetKeys + 1, getKeyCount.get())
        assertFalse(recovered.isEmpty())
    }

    private fun buildMapKeyStore(
        keys: ConcurrentHashMap<String, SecretKey>,
        getKeyCounter: AtomicInteger
    ): KeyStore {
        val spi = object : KeyStoreSpi() {
            override fun engineGetKey(alias: String, password: CharArray?): Key? {
                getKeyCounter.incrementAndGet()
                return keys[alias]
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
                if (key is SecretKey) keys[alias] = key
            }

            override fun engineSetKeyEntry(
                alias: String,
                key: ByteArray,
                chain: Array<Certificate>?
            ) = Unit

            override fun engineSetCertificateEntry(alias: String, cert: Certificate) = Unit
            override fun engineDeleteEntry(alias: String) {
                keys.remove(alias)
            }

            override fun engineAliases(): Enumeration<String> = Collections.enumeration(keys.keys)
            override fun engineContainsAlias(alias: String): Boolean = keys.containsKey(alias)
            override fun engineSize(): Int = keys.size
            override fun engineIsKeyEntry(alias: String): Boolean = keys.containsKey(alias)
            override fun engineIsCertificateEntry(alias: String): Boolean = false
            override fun engineGetCertificateAlias(cert: Certificate): String? = null
            override fun engineStore(stream: OutputStream?, password: CharArray?) = Unit
            override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
        }
        return object : KeyStore(spi, null, "AndroidKeyStore") {}.apply { load(null) }
    }
}
