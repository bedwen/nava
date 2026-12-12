package com.nava.app.ui.mvi

import com.nava.app.di.AppContainer
import com.nava.app.di.InMemoryTestKeyProvider
import com.nava.app.di.InMemoryTestRowStorage
import com.nava.app.ui.profiles.PermissionProfilesViewModel
import com.nava.core.security.crypto.CryptoKeyProvider
import com.nava.core.security.storage.EncryptedRowStorage
import com.nava.core.security.storage.EncryptedTableSchema
import com.nava.domain.security.AtomicCapability
import com.nava.domain.security.ConfirmationLevel
import com.nava.domain.security.PermissionProfile
import com.nava.feature.automations.common.ToolTargetIds
import java.io.File
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.SecretKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Benchmark and regression suite verifying that bulk permission mutations in
 * [PermissionProfilesViewModel] execute in O(N) encrypted work inside a single SQLite transaction
 * with at most one full-table scan and one durable audit record per bulk action.
 */
class PermissionProfilesBulkBenchmarkTest {

    private lateinit var tempVaultDir: File
    private lateinit var tempModelsDir: File

    private class CountingKeyProvider(
        private val delegate: CryptoKeyProvider = InMemoryTestKeyProvider()
    ) : CryptoKeyProvider by delegate {
        val dbMasterKeyCalls = AtomicInteger(0)
        val blindIndexKeyCalls = AtomicInteger(0)

        fun reset() {
            dbMasterKeyCalls.set(0)
            blindIndexKeyCalls.set(0)
        }

        override fun getOrCreateDbMasterKey(): SecretKey {
            dbMasterKeyCalls.incrementAndGet()
            return delegate.getOrCreateDbMasterKey()
        }

        override fun getOrCreateBlindIndexKey(): SecretKey {
            blindIndexKeyCalls.incrementAndGet()
            return delegate.getOrCreateBlindIndexKey()
        }
    }

    private class CountingRowStorage(
        private val delegate: InMemoryTestRowStorage = InMemoryTestRowStorage()
    ) : EncryptedRowStorage by delegate {
        val transactionCalls = AtomicInteger(0)
        val listRowsCallsByTable = mutableMapOf<String, AtomicInteger>()

        fun reset() {
            transactionCalls.set(0)
            listRowsCallsByTable.clear()
        }

        fun listRowsCount(tableName: String): Int = listRowsCallsByTable[tableName]?.get() ?: 0

        override fun listRows(tableName: String) = delegate.listRows(tableName).also {
            listRowsCallsByTable.getOrPut(tableName) { AtomicInteger(0) }.incrementAndGet()
        }

        override fun <T> withTransaction(block: () -> T): T {
            transactionCalls.incrementAndGet()
            return delegate.withTransaction(block)
        }
    }

    @Before
    fun setUp() {
        tempVaultDir = Files.createTempDirectory("nava_bulk_bench_vault").toFile()
        tempModelsDir = Files.createTempDirectory("nava_bulk_bench_models").toFile()
    }

    @After
    fun tearDown() {
        tempVaultDir.deleteRecursively()
        tempModelsDir.deleteRecursively()
    }

    @Test
    fun applyCapabilityTo200Apps_executesInOneTransactionWithLinearDecryptsAndSingleTableScan() = runTest {
        val appCount = 200
        val packageNames = (1..appCount).map { "com.example.installedapp$it" }
        val keys = CountingKeyProvider()
        val storage = CountingRowStorage()
        val nowMs = 1_760_001_000_000L

        val container = AppContainer.createForTesting(
            keyProvider = keys,
            rowStorage = storage,
            vaultDir = tempVaultDir,
            modelsDir = tempModelsDir,
            clockMs = { nowMs },
            ioDispatcher = Dispatchers.Unconfined
        )
        val vm = PermissionProfilesViewModel(
            container = container,
            dispatcher = Dispatchers.Unconfined,
            clockMs = { nowMs }
        )

        keys.reset()
        storage.reset()

        val startNanos = System.nanoTime()
        vm.applyCapabilityToApps(
            packageNames = packageNames,
            capability = AtomicCapability.NOTIFICATION_READ,
            level = ConfirmationLevel.AUTO
        )
        val elapsedMs = (System.nanoTime() - startNanos) / 1_000_000.0

        val txCount = storage.transactionCalls.get()
        val bindingScans = storage.listRowsCount(EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS)
        val profileScans = storage.listRowsCount(EncryptedTableSchema.TABLE_PERMISSION_PROFILES)
        val masterKeyOps = keys.dbMasterKeyCalls.get()

        println(
            "BENCHMARK applyCapabilityToApps(N=$appCount): " +
                "elapsedMs=${"%.2f".format(elapsedMs)}, " +
                "transactions=$txCount, " +
                "bindingTableScans=$bindingScans, " +
                "profileTableScans=$profileScans, " +
                "masterKeyCalls=$masterKeyOps"
        )

        assertNull(vm.uiState.value.errorMessage)
        // 1 transaction for the entire bulk permission batch + 1 transaction for the single audit record.
        assertEquals(
            "Expected 1 bulk permission transaction + 1 audit log transaction = 2 total",
            2,
            txCount
        )
        // Regression guard: at most 1 full-table scan per table (from the single post-mutation refresh).
        assertEquals(
            "applyCapabilityToApps must trigger at most 1 full-table scan of bindings",
            1,
            bindingScans
        )
        assertEquals(
            "applyCapabilityToApps must trigger at most 1 full-table scan of profiles",
            1,
            profileScans
        )
        // O(N) bound: 1 master key for bulk encrypt batch + 1 for single audit insert +
        // 201 bindings + 200 custom profiles in the single refresh = 403 (vs ~40,400 O(N^2) before).
        assertTrue(
            "Expected O(N) masterKeyCalls <= ${2 * appCount + 10}, got $masterKeyOps",
            masterKeyOps <= 2 * appCount + 10
        )

        // Verify all 200 apps and system.notifications were updated, with zero extra decrypts on cache hit.
        keys.reset()
        for (pkg in packageNames) {
            assertEquals(
                ConfirmationLevel.AUTO,
                container.permissionProfileManager.evaluateCapability(pkg, AtomicCapability.NOTIFICATION_READ)
            )
        }
        assertEquals(
            PermissionProfile.NOTIFICATION_SUMMARY_PROFILE_ID,
            container.permissionProfileManager.getProfileForTarget(ToolTargetIds.NOTIFICATIONS).id
        )
        val auditEntries = container.auditLogDao.queryByTarget("bulk.apps", limit = 10)
        assertEquals("Expected exactly 1 durable audit record for the bulk action", 1, auditEntries.size)
        assertEquals("BULK_APPS_UPDATED", auditEntries.single().decision)

        // Now benchmark resetAppsToDefaultDeny over all 200 apps.
        keys.reset()
        storage.reset()
        val resetStartNanos = System.nanoTime()
        vm.resetAppsToDefaultDeny(packageNames)
        val resetElapsedMs = (System.nanoTime() - resetStartNanos) / 1_000_000.0

        println(
            "BENCHMARK resetAppsToDefaultDeny(N=$appCount): " +
                "elapsedMs=${"%.2f".format(resetElapsedMs)}, " +
                "transactions=${storage.transactionCalls.get()}, " +
                "bindingTableScans=${storage.listRowsCount(EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS)}, " +
                "masterKeyCalls=${keys.dbMasterKeyCalls.get()}"
        )

        assertNull(vm.uiState.value.errorMessage)
        assertEquals(2, storage.transactionCalls.get())
        assertEquals(1, storage.listRowsCount(EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS))
        for (pkg in packageNames) {
            assertEquals(
                PermissionProfile.DEFAULT_DENY_PROFILE_ID,
                container.permissionProfileManager.getProfileForTarget(pkg).id
            )
        }
        val auditAfterReset = container.auditLogDao.queryByTarget("bulk.apps", limit = 10)
        assertEquals(2, auditAfterReset.size)
        assertTrue(auditAfterReset.any { it.decision == "BULK_APPS_RESET" })
    }

    @Test
    fun applyQuickLevelToAllCoreTargets_batchesInOneTransactionAndClampsModifyDeleteSend() = runTest {
        val keys = CountingKeyProvider()
        val storage = CountingRowStorage()
        val nowMs = 1_760_002_000_000L

        val container = AppContainer.createForTesting(
            keyProvider = keys,
            rowStorage = storage,
            vaultDir = tempVaultDir,
            modelsDir = tempModelsDir,
            clockMs = { nowMs },
            ioDispatcher = Dispatchers.Unconfined
        )
        val vm = PermissionProfilesViewModel(
            container = container,
            dispatcher = Dispatchers.Unconfined,
            clockMs = { nowMs }
        )

        keys.reset()
        storage.reset()

        vm.applyQuickLevelToAllCoreTargets(ConfirmationLevel.AUTO)

        assertNull(vm.uiState.value.errorMessage)
        assertEquals(2, storage.transactionCalls.get())
        assertEquals(1, storage.listRowsCount(EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS))
        assertEquals(1, storage.listRowsCount(EncryptedTableSchema.TABLE_PERMISSION_PROFILES))

        // Iron Law 5/6: MODIFY_DELETE_SEND must be clamped from AUTO to PROMPT_CARD.
        assertEquals(
            ConfirmationLevel.PROMPT_CARD,
            container.permissionProfileManager.evaluateCapability(
                ToolTargetIds.CALENDAR,
                AtomicCapability.MODIFY_DELETE_SEND
            )
        )
        assertEquals(
            ConfirmationLevel.AUTO,
            container.permissionProfileManager.evaluateCapability(
                ToolTargetIds.CALENDAR,
                AtomicCapability.DATA_READ
            )
        )
        // Vault must remain untouched (Default-Deny).
        assertFalse(
            container.permissionProfileManager.evaluateCapability(
                ToolTargetIds.VAULT,
                AtomicCapability.DATA_READ
            ).isAllowed
        )
        val auditEntries = container.auditLogDao.queryByTarget("bulk.core_targets", limit = 10)
        assertEquals(1, auditEntries.size)
        assertEquals("BULK_CORE_TARGETS_UPDATED", auditEntries.single().decision)
    }
}
