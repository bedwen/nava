package com.nava.core.security.policy

import com.nava.core.security.crypto.CryptoKeyProvider
import com.nava.core.security.storage.EncryptedRowStorage
import com.nava.core.security.storage.EncryptedSqliteStore
import com.nava.core.security.storage.EncryptedTableSchema
import com.nava.core.security.testing.InMemoryRowStorage
import com.nava.core.security.testing.InMemorySoftwareKeyProvider
import com.nava.domain.security.AtomicCapability
import com.nava.domain.security.BulkPermissionUpdate
import com.nava.domain.security.ConfirmationLevel
import com.nava.domain.security.PermissionProfile
import com.nava.domain.security.PermissionProfilePreset
import java.security.InvalidKeyException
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
class PermissionProfileCacheVerificationTest {

    private class CountingKeyProvider(
        private val delegate: CryptoKeyProvider = InMemorySoftwareKeyProvider()
    ) : CryptoKeyProvider by delegate {
        val dbMasterKeyCalls = AtomicInteger(0)
        val blindIndexKeyCalls = AtomicInteger(0)

        @Volatile
        var deviceLocked: Boolean = false

        fun resetCounts() {
            dbMasterKeyCalls.set(0)
            blindIndexKeyCalls.set(0)
        }

        override fun getOrCreateDbMasterKey(): SecretKey {
            dbMasterKeyCalls.incrementAndGet()
            if (deviceLocked) {
                throw InvalidKeyException("Device locked")
            }
            return delegate.getOrCreateDbMasterKey()
        }

        override fun getOrCreateBlindIndexKey(): SecretKey {
            blindIndexKeyCalls.incrementAndGet()
            return delegate.getOrCreateBlindIndexKey()
        }
    }

    private class CountingRowStorage(
        val delegate: InMemoryRowStorage = InMemoryRowStorage()
    ) : EncryptedRowStorage by delegate {
        val transactionCalls = AtomicInteger(0)
        val listRowsByTable = mutableMapOf<String, AtomicInteger>()

        fun resetCounts() {
            transactionCalls.set(0)
            listRowsByTable.clear()
        }

        fun listRowsCount(tableName: String): Int = listRowsByTable[tableName]?.get() ?: 0

        override fun listRows(tableName: String) = delegate.listRows(tableName).also {
            listRowsByTable.getOrPut(tableName) { AtomicInteger(0) }.incrementAndGet()
        }

        override fun <T> withTransaction(block: () -> T): T {
            transactionCalls.incrementAndGet()
            return delegate.withTransaction(block)
        }
    }

    private fun customProfile(
        id: String,
        notificationRead: ConfirmationLevel = ConfirmationLevel.AUTO,
        dataRead: ConfirmationLevel = ConfirmationLevel.PROMPT_CARD
    ) = PermissionProfile(
        id = id,
        name = "Custom $id",
        preset = PermissionProfilePreset.CUSTOM,
        capabilities = mapOf(
            AtomicCapability.NOTIFICATION_READ to notificationRead,
            AtomicCapability.DATA_READ to dataRead,
            AtomicCapability.CREATE_DRAFT to ConfirmationLevel.DISABLED,
            AtomicCapability.MODIFY_DELETE_SEND to ConfirmationLevel.DISABLED,
            AtomicCapability.APP_LAUNCH to ConfirmationLevel.DISABLED
        )
    )

    @Test
    fun unlockedCacheHitsExecuteZeroKeystoreAndZeroDecryptCalls() = runTest {
        val keys = CountingKeyProvider()
        val storage = CountingRowStorage()
        val store = EncryptedSqliteStore(
            storage = storage,
            keyProvider = keys,
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )
        val manager = PermissionProfileManager(store = store, clockEpochSec = { 1_000L })

        manager.saveProfile(customProfile("custom_chat"))
        manager.assignTargetToProfile("pkg:com.preset", PermissionProfile.NOTIFICATION_SUMMARY_PROFILE_ID)
        manager.assignTargetToProfile("pkg:com.custom", "custom_chat")

        // Warm once for preset-bound, custom-bound, and unbound targets.
        assertEquals(
            PermissionProfile.NOTIFICATION_SUMMARY_PROFILE_ID,
            manager.getProfileForTarget("pkg:com.preset").id
        )
        assertEquals("custom_chat", manager.getProfileForTarget("pkg:com.custom").id)
        assertEquals(
            PermissionProfile.DEFAULT_DENY_PROFILE_ID,
            manager.getProfileForTarget("pkg:com.unbound").id
        )

        keys.resetCounts()
        storage.resetCounts()

        // Repeated unlocked reads must hit the verified cache with zero Keystore/crypto calls.
        repeat(50) {
            assertEquals(
                PermissionProfile.NOTIFICATION_SUMMARY_PROFILE_ID,
                manager.getProfileForTarget("pkg:com.preset").id
            )
            assertEquals(
                ConfirmationLevel.AUTO,
                manager.evaluateCapability("pkg:com.preset", AtomicCapability.NOTIFICATION_READ)
            )
            assertEquals("custom_chat", manager.getProfileForTarget("pkg:com.custom").id)
            assertEquals(
                ConfirmationLevel.PROMPT_CARD,
                manager.evaluateCapability("pkg:com.custom", AtomicCapability.DATA_READ)
            )
            assertEquals(
                PermissionProfile.DEFAULT_DENY_PROFILE_ID,
                manager.getProfileForTarget("pkg:com.unbound").id
            )
            assertEquals(
                ConfirmationLevel.DISABLED,
                manager.evaluateCapability("pkg:com.unbound", AtomicCapability.NOTIFICATION_READ)
            )
        }

        assertEquals(
            "Verified cache hits must not invoke getOrCreateDbMasterKey() / AES-GCM decrypt",
            0,
            keys.dbMasterKeyCalls.get()
        )
        assertEquals(
            "Verified cache hits must not invoke getOrCreateBlindIndexKey() / HMAC",
            0,
            keys.blindIndexKeyCalls.get()
        )
        assertEquals(0, storage.listRowsCount(EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS))
        assertEquals(0, storage.listRowsCount(EncryptedTableSchema.TABLE_PERMISSION_PROFILES))
    }

    @Test
    fun coldStartWarmingIsSinglePassOOfBPlusPAndWritesNeverTriggerRewarm() = runTest {
        val keys = CountingKeyProvider()
        val storage = CountingRowStorage()
        val store = EncryptedSqliteStore(
            storage = storage,
            keyProvider = keys,
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )

        // Seed 10 custom profiles and 30 bindings from a previous process.
        val previous = PermissionProfileManager(store = store, clockEpochSec = { 500L })
        val profiles = (1..10).map { customProfile("custom_$it") }
        val assignments = (1..30).associate { i -> "pkg:com.app$i" to "custom_${((i - 1) % 10) + 1}" }
        previous.applyBulkUpdate(BulkPermissionUpdate(profilesToSave = profiles, targetAssignments = assignments))

        // Fresh cold manager simulating process restart.
        val cold = PermissionProfileManager(store = store, clockEpochSec = { 1_000L })
        keys.resetCounts()
        storage.resetCounts()

        // First read resolves target 1 (2 direct decrypts: binding + custom profile) and warms once
        // via two hoisted single-pass scans (1 key lookup for profiles + 1 for bindings = 4 total,
        // proving O(B + P) single-pass loading with no N+1 per-binding lookups).
        assertEquals("custom_1", cold.getProfileForTarget("pkg:com.app1").id)
        assertEquals(1, storage.listRowsCount(EncryptedTableSchema.TABLE_PERMISSION_PROFILES))
        assertEquals(1, storage.listRowsCount(EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS))
        assertEquals(
            "Expected 2 direct decrypts + 2 hoisted single-pass scans (profiles + bindings) = 4",
            4,
            keys.dbMasterKeyCalls.get()
        )

        // Every other target must now be a verified cache hit with zero crypto calls.
        keys.resetCounts()
        storage.resetCounts()
        for (i in 1..30) {
            assertEquals("custom_${((i - 1) % 10) + 1}", cold.getProfileForTarget("pkg:com.app$i").id)
        }
        assertEquals(0, keys.dbMasterKeyCalls.get())
        assertEquals(0, keys.blindIndexKeyCalls.get())

        // Write-through mutations must NOT invalidate the cache or trigger full-table re-warms.
        cold.saveProfile(customProfile("custom_1", dataRead = ConfirmationLevel.BIOMETRIC))
        cold.assignTargetToProfile("pkg:com.app2", PermissionProfile.DEFAULT_DENY_PROFILE_ID)
        storage.resetCounts()
        keys.resetCounts()

        assertEquals(
            ConfirmationLevel.BIOMETRIC,
            cold.evaluateCapability("pkg:com.app1", AtomicCapability.DATA_READ)
        )
        assertEquals(
            ConfirmationLevel.DISABLED,
            cold.evaluateCapability("pkg:com.app2", AtomicCapability.NOTIFICATION_READ)
        )
        assertEquals(
            ConfirmationLevel.AUTO,
            cold.evaluateCapability("pkg:com.app3", AtomicCapability.NOTIFICATION_READ)
        )
        assertEquals(0, keys.dbMasterKeyCalls.get())
        assertEquals(0, keys.blindIndexKeyCalls.get())
        assertEquals(0, storage.listRowsCount(EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS))
        assertEquals(0, storage.listRowsCount(EncryptedTableSchema.TABLE_PERMISSION_PROFILES))
    }

    @Test
    fun unlockedTamperAndCrossRowSwapBypassVerifiedCacheAndThrowAead() = runTest {
        val keys = CountingKeyProvider()
        val rawStorage = InMemoryRowStorage()
        val store = EncryptedSqliteStore(
            storage = rawStorage,
            keyProvider = keys,
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )
        val manager = PermissionProfileManager(store = store, clockEpochSec = { 1_000L })
        manager.saveProfile(customProfile("custom_a", notificationRead = ConfirmationLevel.AUTO))
        manager.assignTargetToProfile("pkg:com.a", "custom_a")
        manager.assignTargetToProfile("pkg:com.b", PermissionProfile.DEFAULT_DENY_PROFILE_ID)

        // Warm and verify cache hit performs 0 decrypts.
        assertEquals(ConfirmationLevel.AUTO, manager.evaluateCapability("pkg:com.a", AtomicCapability.NOTIFICATION_READ))
        keys.resetCounts()
        assertEquals(ConfirmationLevel.AUTO, manager.evaluateCapability("pkg:com.a", AtomicCapability.NOTIFICATION_READ))
        assertEquals(0, keys.dbMasterKeyCalls.get())

        // 1. Tamper custom profile row -> digest mismatch -> AES-GCM decrypt -> AEADBadTagException.
        val profileRow = rawStorage.allRawRows(EncryptedTableSchema.TABLE_PERMISSION_PROFILES).single()
        val tamperedProfileBlob = profileRow.payloadBlob.copyOf().apply {
            this[lastIndex] = (this[lastIndex].toInt() xor 0x01).toByte()
        }
        assertTrue(rawStorage.replaceRawBlob(EncryptedTableSchema.TABLE_PERMISSION_PROFILES, profileRow.rowId, tamperedProfileBlob))
        try {
            manager.evaluateCapability("pkg:com.a", AtomicCapability.NOTIFICATION_READ)
            fail("Expected AEADBadTagException on tampered custom profile")
        } catch (_: AEADBadTagException) {
            assertTrue("Tamper fallback must invoke AES-GCM decryption", keys.dbMasterKeyCalls.get() > 0)
        }
        // Restore profile row and verify cache resumes clean operation.
        assertTrue(rawStorage.replaceRawBlob(EncryptedTableSchema.TABLE_PERMISSION_PROFILES, profileRow.rowId, profileRow.payloadBlob))
        assertEquals(ConfirmationLevel.AUTO, manager.evaluateCapability("pkg:com.a", AtomicCapability.NOTIFICATION_READ))

        // 2. Cross-row swap of binding rows -> digest mismatch -> AEADBadTagException for both.
        val bindingRows = rawStorage.allRawRows(EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS)
        assertEquals(2, bindingRows.size)
        rawStorage.replaceRawBlob(
            EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS,
            bindingRows[0].rowId,
            bindingRows[1].payloadBlob
        )
        rawStorage.replaceRawBlob(
            EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS,
            bindingRows[1].rowId,
            bindingRows[0].payloadBlob
        )
        for (target in listOf("pkg:com.a", "pkg:com.b")) {
            try {
                manager.evaluateCapability(target, AtomicCapability.NOTIFICATION_READ)
                fail("Expected AEADBadTagException on swapped binding row for $target")
            } catch (_: AEADBadTagException) {
                // expected
            }
        }
    }

    @Test
    fun applyBulkUpdateCommitsInSingleTransactionAndPreservesLockedFallback() = runTest {
        val keys = CountingKeyProvider()
        val storage = CountingRowStorage()
        val store = EncryptedSqliteStore(
            storage = storage,
            keyProvider = keys,
            dispatcher = UnconfinedTestDispatcher(testScheduler)
        )
        val manager = PermissionProfileManager(store = store, clockEpochSec = { 1_000L })
        // Warm cold cache first.
        manager.getProfileForTarget("pkg:com.seed")

        storage.resetCounts()
        keys.resetCounts()

        val profiles = (1..25).map { customProfile("bulk_$it", notificationRead = ConfirmationLevel.AUTO) }
        val assignments = (1..25).associate { "pkg:com.bulk$it" to "bulk_$it" }
        manager.applyBulkUpdate(
            BulkPermissionUpdate(
                profilesToSave = profiles,
                targetAssignments = assignments
            )
        )

        assertEquals("Bulk update must commit in one SQLite transaction", 1, storage.transactionCalls.get())
        assertEquals("Master key should be acquired once for the entire batch", 1, keys.dbMasterKeyCalls.get())

        // Subsequent unlocked reads hit the write-through cache with zero crypto calls.
        keys.resetCounts()
        for (i in 1..25) {
            assertEquals(
                ConfirmationLevel.AUTO,
                manager.evaluateCapability("pkg:com.bulk$i", AtomicCapability.NOTIFICATION_READ)
            )
        }
        assertEquals(0, keys.dbMasterKeyCalls.get())
        assertEquals(0, keys.blindIndexKeyCalls.get())

        // Revoke via bulk update and lock device -> must stay denied while locked.
        val revokeAssignments = (1..25).associate { "pkg:com.bulk$it" to PermissionProfile.DEFAULT_DENY_PROFILE_ID }
        manager.applyBulkUpdate(BulkPermissionUpdate(targetAssignments = revokeAssignments))
        keys.deviceLocked = true
        for (i in 1..25) {
            assertFalse(
                manager.evaluateCapability("pkg:com.bulk$i", AtomicCapability.NOTIFICATION_READ).isAllowed
            )
        }
    }
}
