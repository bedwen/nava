package com.nava.core.security.storage

import com.nava.core.security.crypto.CryptoKeyProvider
import com.nava.core.security.testing.InMemoryRowStorage
import com.nava.core.security.testing.InMemorySoftwareKeyProvider
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.SecretKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class EncryptedSqliteStoreAndCodecTest {

    @Test
    fun structuredPayloadCodecRoundTripAllSupportedTypes() {
        val sampleBytes = byteArrayOf(1, 2, 3, 127, -1)
        val encoded = StructuredPayloadCodec.encode(formatVersion = 1) {
            writeInt(42)
            writeLong(9_876_543_210L)
            writeBoolean(true)
            writeString("Hello \u0130stanbul")
            writeNullableString(null)
            writeNullableString("present")
            writeBytes(sampleBytes)
            writeStringList(listOf("alpha", "beta"))
            writeStringSet(setOf("z", "a", "m"))
            writeStringMap(mapOf("k2" to "v2", "k1" to "v1"))
        }

        StructuredPayloadCodec.decode(encoded, expectedVersion = 1) { version ->
            assertEquals(1, version)
            assertEquals(42, readInt())
            assertEquals(9_876_543_210L, readLong())
            assertTrue(readBoolean())
            assertEquals("Hello \u0130stanbul", readString())
            assertNull(readNullableString())
            assertEquals("present", readNullableString())
            assertArrayEquals(sampleBytes, readBytes())
            assertEquals(listOf("alpha", "beta"), readStringList())
            assertEquals(setOf("a", "m", "z"), readStringSet())
            assertEquals(mapOf("k1" to "v1", "k2" to "v2"), readStringMap())
        }
    }

    @Test
    fun structuredPayloadCodecRejectsMalformedHeaderVersionBoundsAndTrailingBytes() {
        assertIoException {
            StructuredPayloadCodec.decode(byteArrayOf(1, 2, 3)) { }
        }

        val badMagic = "BAD!1234".toByteArray(Charsets.UTF_8)
        assertIoException {
            StructuredPayloadCodec.decode(badMagic) { }
        }

        val zeroVersionBytes = buildRawHeaderPayload(version = 0)
        assertIoException {
            StructuredPayloadCodec.decode(zeroVersionBytes, expectedVersion = 0) { }
        }

        val v2Bytes = StructuredPayloadCodec.encode(formatVersion = 2) { writeInt(1) }
        assertIoException {
            StructuredPayloadCodec.decode(v2Bytes, expectedVersion = 1) { readInt() }
        }

        val oversizedLenBytes = ByteArrayOutputStream().apply {
            DataOutputStream(this).use { dos ->
                dos.write("NAVA".toByteArray(Charsets.US_ASCII))
                dos.writeInt(1)
                dos.writeInt(StructuredPayloadCodec.MAX_STRING_BYTES + 1)
            }
        }.toByteArray()
        assertIoException {
            StructuredPayloadCodec.decode(oversizedLenBytes) { readString() }
        }

        val truncatedBytes = ByteArrayOutputStream().apply {
            DataOutputStream(this).use { dos ->
                dos.write("NAVA".toByteArray(Charsets.US_ASCII))
                dos.writeInt(1)
                dos.writeInt(50)
                dos.writeByte(65)
            }
        }.toByteArray()
        assertIoException {
            StructuredPayloadCodec.decode(truncatedBytes) { readString() }
        }

        val validWithExtra = StructuredPayloadCodec.encode {
            writeInt(10)
            writeInt(20)
        }
        assertIoException {
            StructuredPayloadCodec.decode(validWithExtra) { readInt() }
        }
    }

    @Test
    fun storeInsertUpsertLookupTouchEvictAndDelete() = runTest {
        val storage = InMemoryRowStorage()
        val keyProvider = InMemorySoftwareKeyProvider()
        val store = EncryptedSqliteStore(
            storage = storage,
            keyProvider = keyProvider,
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )

        val hmac1 = store.computeBlindIndex("note", "n1")
        val rowId1 = store.insertEncrypted(
            tableName = EncryptedTableSchema.TABLE_ENCRYPTED_NOTES,
            lookupHmac = hmac1,
            plaintext = "First body".toByteArray(Charsets.UTF_8),
            epochSec = 100L,
            schemaVersion = 1
        )
        assertEquals(1L, rowId1)

        val foundByIndex = store.findDecryptedByBlindIndex(
            EncryptedTableSchema.TABLE_ENCRYPTED_NOTES,
            hmac1
        )
        assertNotNull(foundByIndex)
        assertEquals("First body", foundByIndex!!.plaintext.toString(Charsets.UTF_8))
        foundByIndex.zeroize()

        val foundById = store.findDecryptedByRowId(
            EncryptedTableSchema.TABLE_ENCRYPTED_NOTES,
            rowId1
        )
        assertNotNull(foundById)
        assertEquals(rowId1, foundById!!.rowId)
        foundById.zeroize()

        val rawBeforeUpsert = storage.inspectRawRow(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES, rowId1)!!

        val upsertedRowId = store.upsertEncryptedByBlindIndex(
            tableName = EncryptedTableSchema.TABLE_ENCRYPTED_NOTES,
            lookupHmac = hmac1,
            plaintext = "Updated body".toByteArray(Charsets.UTF_8),
            epochSec = 200L,
            schemaVersion = 1
        )
        assertEquals(rowId1, upsertedRowId)

        val afterUpsert = store.findDecryptedByRowId(
            EncryptedTableSchema.TABLE_ENCRYPTED_NOTES,
            rowId1
        )!!
        assertEquals(100L, afterUpsert.createdEpochSec)
        assertEquals(200L, afterUpsert.updatedEpochSec)
        assertEquals("Updated body", afterUpsert.plaintext.toString(Charsets.UTF_8))
        afterUpsert.zeroize()

        val rawAfterUpsert = storage.inspectRawRow(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES, rowId1)!!
        assertFalse(rawBeforeUpsert.payloadBlob.contentEquals(rawAfterUpsert.payloadBlob))

        assertTrue(
            store.touchUpdatedEpochSec(
                tableName = EncryptedTableSchema.TABLE_ENCRYPTED_NOTES,
                rowId = rowId1,
                updatedEpochSec = 500L
            )
        )
        val rawAfterTouch = storage.inspectRawRow(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES, rowId1)!!
        assertArrayEquals(rawAfterUpsert.payloadBlob, rawAfterTouch.payloadBlob)
        assertEquals(500L, rawAfterTouch.updatedEpochSec)

        val hmac2 = store.computeBlindIndex("note", "n2")
        val hmac3 = store.computeBlindIndex("note", "n3")
        store.insertEncrypted(
            tableName = EncryptedTableSchema.TABLE_ENCRYPTED_NOTES,
            lookupHmac = hmac2,
            plaintext = "Second".toByteArray(Charsets.UTF_8),
            epochSec = 300L
        )
        store.insertEncrypted(
            tableName = EncryptedTableSchema.TABLE_ENCRYPTED_NOTES,
            lookupHmac = hmac3,
            plaintext = "Third".toByteArray(Charsets.UTF_8),
            epochSec = 400L
        )

        val recent = store.listRecentDecrypted(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES, limit = 2)
        assertEquals(2, recent.size)
        assertEquals("Updated body", recent[0].plaintext.toString(Charsets.UTF_8))
        assertEquals("Third", recent[1].plaintext.toString(Charsets.UTF_8))
        recent.forEach { it.zeroize() }

        val evictedCount = store.evictLru(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES, maxEntries = 2)
        assertEquals(1, evictedCount)
        assertNull(store.findDecryptedByBlindIndex(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES, hmac2))

        assertTrue(store.deleteByBlindIndex(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES, hmac3))
        assertFalse(store.deleteByBlindIndex(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES, hmac3))

        val remaining = store.listAllDecrypted(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES)
        assertEquals(1, remaining.size)
        remaining.forEach { it.zeroize() }

        assertTrue(store.deleteByRowId(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES, rowId1))
        assertFalse(store.deleteByRowId(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES, rowId1))

        store.close()
    }

    @Test
    fun storeRejectsDisallowedTablesAndInvalidParameters() = runTest {
        val store = EncryptedSqliteStore(
            storage = InMemoryRowStorage(),
            keyProvider = InMemorySoftwareKeyProvider(),
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )

        try {
            store.insertEncrypted(
                tableName = "sqlite_master",
                lookupHmac = "abcd",
                plaintext = byteArrayOf(1),
                epochSec = 10L
            )
            fail("Expected IllegalArgumentException for disallowed table")
        } catch (_: IllegalArgumentException) {
            // Expected
        }

        try {
            store.insertEncrypted(
                tableName = EncryptedTableSchema.TABLE_AUDIT_LOGS,
                lookupHmac = " ",
                plaintext = byteArrayOf(1),
                epochSec = 10L
            )
            fail("Expected IllegalArgumentException for blank lookupHmac")
        } catch (_: IllegalArgumentException) {
            // Expected
        }

        try {
            store.insertEncrypted(
                tableName = EncryptedTableSchema.TABLE_AUDIT_LOGS,
                lookupHmac = "abcd",
                plaintext = byteArrayOf(1),
                epochSec = 10L,
                schemaVersion = 0
            )
            fail("Expected IllegalArgumentException for non-positive schemaVersion")
        } catch (_: IllegalArgumentException) {
            // Expected
        }
    }

    @Test
    fun computeStructuredBlindIndexIsNullByteSafeAndSeparatesSegments() = runTest {
        val store = EncryptedSqliteStore(
            storage = InMemoryRowStorage(),
            keyProvider = InMemorySoftwareKeyProvider(),
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )

        val h1 = store.computeStructuredBlindIndex("audit_target", "app\u0000injected")
        val h2 = store.computeStructuredBlindIndex("audit_target", "app\u0000injected")
        assertEquals(64, h1.length)
        assertEquals(h1, h2)

        val boundary1 = store.computeStructuredBlindIndex("a", "bc")
        val boundary2 = store.computeStructuredBlindIndex("ab", "c")
        assertFalse(boundary1 == boundary2)

        val nullBoundary1 = store.computeStructuredBlindIndex("a\u0000b", "c")
        val nullBoundary2 = store.computeStructuredBlindIndex("a", "b\u0000c")
        assertFalse(nullBoundary1 == nullBoundary2)

        try {
            store.computeStructuredBlindIndex()
            fail("Expected IllegalArgumentException for empty segments")
        } catch (_: IllegalArgumentException) {
            // Expected
        }
    }

    @Test
    fun listRecentDecryptedByBlindIndexReturnsIndexedRowsNewestFirst() = runTest {
        val store = EncryptedSqliteStore(
            storage = InMemoryRowStorage(),
            keyProvider = InMemorySoftwareKeyProvider(),
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )

        val targetHmac = store.computeStructuredBlindIndex("audit_target", "com.example.target")
        val otherHmac = store.computeStructuredBlindIndex("audit_target", "com.example.other")

        store.insertEncrypted(
            tableName = EncryptedTableSchema.TABLE_AUDIT_LOGS,
            lookupHmac = targetHmac,
            plaintext = "oldest".toByteArray(Charsets.UTF_8),
            epochSec = 100L
        )
        store.insertEncrypted(
            tableName = EncryptedTableSchema.TABLE_AUDIT_LOGS,
            lookupHmac = otherHmac,
            plaintext = "other".toByteArray(Charsets.UTF_8),
            epochSec = 500L
        )
        store.insertEncrypted(
            tableName = EncryptedTableSchema.TABLE_AUDIT_LOGS,
            lookupHmac = targetHmac,
            plaintext = "middle".toByteArray(Charsets.UTF_8),
            epochSec = 200L
        )
        store.insertEncrypted(
            tableName = EncryptedTableSchema.TABLE_AUDIT_LOGS,
            lookupHmac = targetHmac,
            plaintext = "newest".toByteArray(Charsets.UTF_8),
            epochSec = 300L
        )

        assertTrue(
            store.listRecentDecryptedByBlindIndex(
                tableName = EncryptedTableSchema.TABLE_AUDIT_LOGS,
                lookupHmac = targetHmac,
                limit = 0
            ).isEmpty()
        )

        val top2 = store.listRecentDecryptedByBlindIndex(
            tableName = EncryptedTableSchema.TABLE_AUDIT_LOGS,
            lookupHmac = targetHmac,
            limit = 2
        )
        assertEquals(2, top2.size)
        assertEquals("newest", top2[0].plaintext.toString(Charsets.UTF_8))
        assertEquals("middle", top2[1].plaintext.toString(Charsets.UTF_8))
        top2.forEach { it.zeroize() }
    }

    @Test
    fun slowAuditScanDoesNotBlockConcurrentActionCacheOrPermissionLookup() = runBlocking {
        val delegate = InMemoryRowStorage()
        val scanStarted = CountDownLatch(1)
        val allowScanFinish = CountDownLatch(1)
        val gatingStorage = object : EncryptedRowStorage by delegate {
            override fun listRecent(tableName: String, limit: Int): List<RawEncryptedRow> {
                val rows = delegate.listRecent(tableName, limit)
                if (tableName == EncryptedTableSchema.TABLE_AUDIT_LOGS) {
                    scanStarted.countDown()
                    assertTrue(
                        "Timed out waiting to release slow audit scan",
                        allowScanFinish.await(5, TimeUnit.SECONDS)
                    )
                }
                return rows
            }
        }
        val executor = Executors.newFixedThreadPool(4)
        val dispatcher = executor.asCoroutineDispatcher()
        try {
            val store = EncryptedSqliteStore(
                storage = gatingStorage,
                keyProvider = InMemorySoftwareKeyProvider(),
                dispatcher = dispatcher
            )
            val auditHmac = store.computeStructuredBlindIndex("audit", "entry1")
            val cacheHmac = store.computeBlindIndex("en", "set alarm")
            val permHmac = store.computeStructuredBlindIndex("binding", "com.example.app")

            store.insertEncrypted(
                tableName = EncryptedTableSchema.TABLE_AUDIT_LOGS,
                lookupHmac = auditHmac,
                plaintext = "audit-payload".toByteArray(Charsets.UTF_8),
                epochSec = 100L
            )
            store.insertEncrypted(
                tableName = EncryptedTableSchema.TABLE_ACTION_CACHE,
                lookupHmac = cacheHmac,
                plaintext = "cached-plan".toByteArray(Charsets.UTF_8),
                epochSec = 101L
            )
            store.insertEncrypted(
                tableName = EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS,
                lookupHmac = permHmac,
                plaintext = "profile-binding".toByteArray(Charsets.UTF_8),
                epochSec = 102L
            )

            val slowScan = async(Dispatchers.Default) {
                store.listRecentDecrypted(EncryptedTableSchema.TABLE_AUDIT_LOGS, limit = 50)
            }
            assertTrue(
                "Slow audit scan did not enter storage.listRecent",
                scanStarted.await(5, TimeUnit.SECONDS)
            )

            // Both point lookups must complete while the audit scan is still active.
            val (cacheRow, permRow) = withTimeout(2_000L) {
                val cacheDeferred = async(Dispatchers.Default) {
                    store.findDecryptedByBlindIndex(EncryptedTableSchema.TABLE_ACTION_CACHE, cacheHmac)
                }
                val permDeferred = async(Dispatchers.Default) {
                    store.findDecryptedByBlindIndex(
                        EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS,
                        permHmac
                    )
                }
                cacheDeferred.await() to permDeferred.await()
            }

            assertNotNull(cacheRow)
            assertEquals("cached-plan", cacheRow!!.plaintext.toString(Charsets.UTF_8))
            cacheRow.zeroize()

            assertNotNull(permRow)
            assertEquals("profile-binding", permRow!!.plaintext.toString(Charsets.UTF_8))
            permRow.zeroize()

            allowScanFinish.countDown()
            val auditRows = slowScan.await()
            assertEquals(1, auditRows.size)
            assertEquals("audit-payload", auditRows[0].plaintext.toString(Charsets.UTF_8))
            auditRows.forEach { it.zeroize() }
            store.close()
        } finally {
            allowScanFinish.countDown()
            dispatcher.close()
            executor.shutdownNow()
        }
    }

    @Test
    fun closeWaitsForInFlightReadsAndWritesWithoutDatabaseClosedRace() = runBlocking {
        val delegate = InMemoryRowStorage()
        val closed = AtomicBoolean(false)
        val readEntered = CountDownLatch(1)
        val allowReadFinish = CountDownLatch(1)
        val writeEntered = CountDownLatch(1)
        val allowWriteFinish = CountDownLatch(1)
        val storageCloseCalled = CountDownLatch(1)

        val racingStorage = object : EncryptedRowStorage by delegate {
            private fun checkOpen() {
                check(!closed.get()) { "Database already closed" }
            }

            override fun findByLookupHmac(tableName: String, lookupHmac: String): RawEncryptedRow? {
                checkOpen()
                if (tableName == EncryptedTableSchema.TABLE_ACTION_CACHE) {
                    readEntered.countDown()
                    assertTrue(allowReadFinish.await(5, TimeUnit.SECONDS))
                }
                checkOpen()
                return delegate.findByLookupHmac(tableName, lookupHmac)
            }

            override fun insertRow(tableName: String, row: RawEncryptedRow) {
                checkOpen()
                if (tableName == EncryptedTableSchema.TABLE_AUDIT_LOGS) {
                    writeEntered.countDown()
                    assertTrue(allowWriteFinish.await(5, TimeUnit.SECONDS))
                }
                checkOpen()
                delegate.insertRow(tableName, row)
            }

            override fun close() {
                closed.set(true)
                storageCloseCalled.countDown()
                delegate.close()
            }
        }

        val executor = Executors.newFixedThreadPool(4)
        val dispatcher = executor.asCoroutineDispatcher()
        try {
            val store = EncryptedSqliteStore(
                storage = racingStorage,
                keyProvider = InMemorySoftwareKeyProvider(),
                dispatcher = dispatcher
            )
            val cacheHmac = store.computeBlindIndex("en", "ping")
            store.insertEncrypted(
                tableName = EncryptedTableSchema.TABLE_ACTION_CACHE,
                lookupHmac = cacheHmac,
                plaintext = "pong".toByteArray(Charsets.UTF_8),
                epochSec = 100L
            )

            val inFlightRead = async(Dispatchers.Default) {
                store.findDecryptedByBlindIndex(EncryptedTableSchema.TABLE_ACTION_CACHE, cacheHmac)
            }
            val inFlightWrite = async(Dispatchers.Default) {
                store.insertEncrypted(
                    tableName = EncryptedTableSchema.TABLE_AUDIT_LOGS,
                    lookupHmac = store.computeStructuredBlindIndex("audit", "w1"),
                    plaintext = "entry".toByteArray(Charsets.UTF_8),
                    epochSec = 101L
                )
            }

            assertTrue("Read did not enter storage", readEntered.await(5, TimeUnit.SECONDS))
            assertTrue("Write did not enter storage", writeEntered.await(5, TimeUnit.SECONDS))

            val closeJob = launch(Dispatchers.Default) { store.close() }

            // close() must wait while both read and write are in flight.
            assertFalse(
                "storage.close() must not run while read and write are active",
                storageCloseCalled.await(150, TimeUnit.MILLISECONDS)
            )

            // Release the write; close() must STILL wait for the active read.
            allowWriteFinish.countDown()
            assertEquals(1L, inFlightWrite.await())
            assertFalse(
                "storage.close() must not run while read is still active",
                storageCloseCalled.await(150, TimeUnit.MILLISECONDS)
            )

            // Release the read; now close() must complete cleanly.
            allowReadFinish.countDown()
            val readResult = inFlightRead.await()
            assertNotNull(readResult)
            assertEquals("pong", readResult!!.plaintext.toString(Charsets.UTF_8))
            readResult.zeroize()

            withTimeout(5_000L) {
                closeJob.join()
            }
            assertTrue("Expected storage.close() to be invoked", closed.get())
        } finally {
            allowReadFinish.countDown()
            allowWriteFinish.countDown()
            dispatcher.close()
            executor.shutdownNow()
        }
    }

    @Test
    fun batchReadsFetchMasterKeyOncePerCallAndSkipFetchWhenEmpty() = runBlocking {
        val baseProvider = InMemorySoftwareKeyProvider()
        val masterKeyFetches = AtomicInteger(0)
        val countingProvider = object : CryptoKeyProvider by baseProvider {
            override fun getOrCreateDbMasterKey(): SecretKey {
                masterKeyFetches.incrementAndGet()
                return baseProvider.getOrCreateDbMasterKey()
            }
        }
        val store = EncryptedSqliteStore(
            storage = InMemoryRowStorage(),
            keyProvider = countingProvider,
            dispatcher = UnconfinedTestDispatcher()
        )

        val hmac = store.computeStructuredBlindIndex("audit", "batch")
        repeat(10) { idx ->
            store.insertEncrypted(
                tableName = EncryptedTableSchema.TABLE_AUDIT_LOGS,
                lookupHmac = hmac,
                plaintext = "row-$idx".toByteArray(Charsets.UTF_8),
                epochSec = 100L + idx
            )
        }

        // Non-empty table: each batch read fetches master key once, not once per row.
        masterKeyFetches.set(0)
        store.listAllDecrypted(EncryptedTableSchema.TABLE_AUDIT_LOGS).forEach { it.zeroize() }
        assertEquals(1, masterKeyFetches.get())

        masterKeyFetches.set(0)
        store.listAllDecryptedSkippingCorrupt(EncryptedTableSchema.TABLE_AUDIT_LOGS).forEach { it.zeroize() }
        assertEquals(1, masterKeyFetches.get())

        masterKeyFetches.set(0)
        store.listRecentDecrypted(EncryptedTableSchema.TABLE_AUDIT_LOGS, limit = 10).forEach { it.zeroize() }
        assertEquals(1, masterKeyFetches.get())

        masterKeyFetches.set(0)
        store.listRecentDecryptedByBlindIndex(
            EncryptedTableSchema.TABLE_AUDIT_LOGS,
            lookupHmac = hmac,
            limit = 10
        ).forEach { it.zeroize() }
        assertEquals(1, masterKeyFetches.get())

        // Empty table: zero master key fetches so locked-device empty reads do not fail.
        masterKeyFetches.set(0)
        assertTrue(store.listAllDecrypted(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES).isEmpty())
        assertTrue(store.listAllDecryptedSkippingCorrupt(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES).isEmpty())
        assertTrue(store.listRecentDecrypted(EncryptedTableSchema.TABLE_ENCRYPTED_NOTES, limit = 10).isEmpty())
        assertTrue(
            store.listRecentDecryptedByBlindIndex(
                EncryptedTableSchema.TABLE_ENCRYPTED_NOTES,
                lookupHmac = hmac,
                limit = 10
            ).isEmpty()
        )
        assertEquals(0, masterKeyFetches.get())

        store.close()
    }

    @Test
    fun concurrentPointLookupLatencyDuring200RowScanBenchmark() = runBlocking {
        val executor = Executors.newFixedThreadPool(4)
        val dispatcher = executor.asCoroutineDispatcher()
        try {
            val store = EncryptedSqliteStore(
                storage = InMemoryRowStorage(),
                keyProvider = InMemorySoftwareKeyProvider(),
                dispatcher = dispatcher
            )

            val payload = ByteArray(1024) { (it % 127).toByte() }
            repeat(200) { idx ->
                store.insertEncrypted(
                    tableName = EncryptedTableSchema.TABLE_AUDIT_LOGS,
                    lookupHmac = store.computeStructuredBlindIndex("audit", "row-$idx"),
                    plaintext = payload,
                    epochSec = 1_000L + idx
                )
            }
            val cacheHmac = store.computeBlindIndex("en", "open settings")
            store.insertEncrypted(
                tableName = EncryptedTableSchema.TABLE_ACTION_CACHE,
                lookupHmac = cacheHmac,
                plaintext = "settings.open".toByteArray(Charsets.UTF_8),
                epochSec = 2_000L
            )

            // Warm up JIT / JCA cipher providers
            repeat(5) {
                store.listRecentDecrypted(EncryptedTableSchema.TABLE_AUDIT_LOGS, 200).forEach { it.zeroize() }
                store.findDecryptedByBlindIndex(EncryptedTableSchema.TABLE_ACTION_CACHE, cacheHmac)?.zeroize()
            }

            // 1) Measure concurrent point lookup latency during active 200-row scans
            val scanCount = AtomicInteger(0)
            val firstScanActive = CountDownLatch(1)
            val backgroundScanners = List(2) {
                launch(Dispatchers.Default) {
                    while (true) {
                        firstScanActive.countDown()
                        val rows = store.listRecentDecrypted(EncryptedTableSchema.TABLE_AUDIT_LOGS, 200)
                        rows.forEach { it.zeroize() }
                        scanCount.incrementAndGet()
                    }
                }
            }
            assertTrue(firstScanActive.await(5, TimeUnit.SECONDS))

            val lookupCount = 100
            val latenciesUs = LongArray(lookupCount)
            for (i in 0 until lookupCount) {
                val startNs = System.nanoTime()
                val row = store.findDecryptedByBlindIndex(EncryptedTableSchema.TABLE_ACTION_CACHE, cacheHmac)
                val elapsedUs = (System.nanoTime() - startNs) / 1_000L
                assertNotNull(row)
                row!!.zeroize()
                latenciesUs[i] = elapsedUs
            }

            backgroundScanners.forEach { it.cancelAndJoin() }

            latenciesUs.sort()
            val p50Us = latenciesUs[lookupCount / 2]
            val p95Us = latenciesUs[(lookupCount * 95) / 100]
            val maxUs = latenciesUs[lookupCount - 1]

            // 2) Measure 4-thread parallel 200-row read throughput
            val parallelStartNs = System.nanoTime()
            val parallelScans = List(4) {
                async(Dispatchers.Default) {
                    repeat(15) {
                        val rows = store.listRecentDecrypted(EncryptedTableSchema.TABLE_AUDIT_LOGS, 200)
                        assertEquals(200, rows.size)
                        rows.forEach { it.zeroize() }
                    }
                }
            }
            parallelScans.awaitAll()
            val parallelElapsedMs = (System.nanoTime() - parallelStartNs) / 1_000_000L

            println(
                "BENCHMARK_METRICS: pointLookup_p50_us=$p50Us, pointLookup_p95_us=$p95Us, " +
                    "pointLookup_max_us=$maxUs, bgScansCompleted=${scanCount.get()}, " +
                    "parallel60Scans_ms=$parallelElapsedMs"
            )
            store.close()
        } finally {
            dispatcher.close()
            executor.shutdownNow()
        }
    }

    private fun buildRawHeaderPayload(version: Int): ByteArray {
        val baos = ByteArrayOutputStream()
        DataOutputStream(baos).use { dos ->
            dos.write("NAVA".toByteArray(Charsets.US_ASCII))
            dos.writeInt(version)
        }
        return baos.toByteArray()
    }

    private fun assertIoException(block: () -> Unit) {
        try {
            block()
            fail("Expected IOException")
        } catch (_: IOException) {
            // Expected
        }
    }
}
