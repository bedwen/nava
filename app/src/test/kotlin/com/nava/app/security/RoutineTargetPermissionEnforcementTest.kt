package com.nava.app.security

import com.nava.app.di.AppContainer
import com.nava.core.security.crypto.CryptoKeyProvider
import com.nava.core.security.dao.AuditLogDao
import com.nava.core.security.dao.EncryptedNoteDao
import com.nava.core.security.firewall.SecurityFirewall
import com.nava.core.security.policy.PermissionProfileManager
import com.nava.core.security.policy.RuleCapabilityGrantManager
import com.nava.core.security.storage.EncryptedSqliteStore
import com.nava.domain.ai.SlotValueAst
import com.nava.domain.automation.RoutineExecutionOutcome
import com.nava.domain.security.AtomicCapability
import com.nava.domain.security.CanonicalToolTargetResolver
import com.nava.domain.security.ConfirmationLevel
import com.nava.domain.security.PermissionProfile
import com.nava.domain.security.RuleActionSpec
import com.nava.domain.security.RuleCapabilityGrant
import com.nava.domain.security.RuleTriggerSpec
import com.nava.domain.security.StoredNote
import com.nava.domain.security.Tainted
import com.nava.domain.tool.NavaTool
import com.nava.domain.tool.ToolCategory
import com.nava.domain.tool.ToolExecutionContext
import com.nava.domain.tool.ToolMetadata
import com.nava.domain.tool.ToolRegistry
import com.nava.domain.tool.ToolResult
import com.nava.domain.ui.MessageKey
import com.nava.domain.ui.UserMessage
import com.nava.feature.automations.common.AutomationNotificationBridge
import com.nava.feature.automations.common.AutomationToolNames
import com.nava.feature.automations.common.CompletionNotificationRequest
import com.nava.feature.automations.common.ForegroundNotificationSpec
import com.nava.feature.automations.common.InteractiveNotificationRequest
import com.nava.feature.automations.common.ToolTargetIds
import com.nava.feature.automations.notes.NotesSearchTool
import com.nava.feature.automations.notes.NotesVaultTool
import com.nava.feature.automations.routine.RoutineExecutor
import com.nava.feature.automations.routine.RoutineWorkScheduler
import java.security.InvalidKeyException
import javax.crypto.SecretKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * End-to-end integration tests verifying that unattended background routines enforce target
 * [PermissionProfile] settings across [SecurityFirewall], [PermissionProfileManager],
 * [RuleCapabilityGrantManager], [RoutineExecutor], [NotesVaultTool.StandardNotesRead],
 * and [NotesSearchTool].
 */
class RoutineTargetPermissionEnforcementTest {

    private class LockableKeyProvider(
        private val delegate: CryptoKeyProvider
    ) : CryptoKeyProvider by delegate {
        @Volatile
        var deviceLocked: Boolean = false

        override fun getOrCreateDbMasterKey(): SecretKey {
            if (deviceLocked) {
                throw InvalidKeyException("Key user not authenticated (device locked)")
            }
            return delegate.getOrCreateDbMasterKey()
        }
    }

    private class RecordingNotificationBridge : AutomationNotificationBridge {
        val completions = mutableListOf<CompletionNotificationRequest>()
        val interactives = mutableListOf<InteractiveNotificationRequest>()

        override fun postCompletionNotification(request: CompletionNotificationRequest) {
            completions.add(request)
        }

        override fun postInteractiveConfirmationNotification(request: InteractiveNotificationRequest) {
            interactives.add(request)
        }

        override fun cancelNotification(notificationId: Int) {}

        override fun createForegroundNotificationSpec(
            taskId: String,
            message: UserMessage
        ): ForegroundNotificationSpec {
            return ForegroundNotificationSpec(1, "ch", taskId, message)
        }
    }

    private class NoOpScheduler : RoutineWorkScheduler {
        override suspend fun schedule(grant: RuleCapabilityGrant) {}
        override suspend fun cancel(ruleId: String) {}
        override suspend fun cancelAll() {}
    }

    private class CapturingTool(
        private val delegate: NavaTool
    ) : NavaTool {
        override val metadata: ToolMetadata = delegate.metadata
        val capturedTargetIds = mutableListOf<String>()

        override suspend fun execute(
            context: ToolExecutionContext,
            arguments: Map<String, Tainted<SlotValueAst>>
        ): ToolResult {
            capturedTargetIds.add(context.targetId)
            return delegate.execute(context, arguments)
        }
    }

    private data class Harness(
        val keyProvider: LockableKeyProvider,
        val store: EncryptedSqliteStore,
        val permissionManager: PermissionProfileManager,
        val ruleGrantManager: RuleCapabilityGrantManager,
        val auditLogDao: AuditLogDao,
        val noteDao: EncryptedNoteDao,
        val firewall: SecurityFirewall,
        val notesReadTool: CapturingTool,
        val notesSearchTool: CapturingTool,
        val safReadTool: CapturingTool,
        val notificationBridge: RecordingNotificationBridge,
        val executor: RoutineExecutor
    )

    private fun createHarness(nowMs: Long = 1_760_000_000_000L): Harness {
        val baseContainer = AppContainer.createForTesting(
            clockMs = { nowMs },
            ioDispatcher = Dispatchers.Unconfined
        )
        val storage = baseContainer.rowStorage
        val keyProvider = LockableKeyProvider(baseContainer.keyProvider)
        val store = EncryptedSqliteStore(
            storage = storage,
            keyProvider = keyProvider,
            dispatcher = Dispatchers.Unconfined
        )
        val permissionManager = PermissionProfileManager(
            store = store,
            clockEpochSec = { nowMs / 1000L }
        )
        val ruleGrantManager = RuleCapabilityGrantManager(
            store = store,
            keyProvider = keyProvider
        )
        val auditLogDao = AuditLogDao(store = store)
        val noteDao = EncryptedNoteDao(store = store)
        val targetResolver = CanonicalToolTargetResolver(permissionEvaluator = permissionManager)
        val firewall = SecurityFirewall(
            permissionEvaluator = permissionManager,
            ruleGrantManager = ruleGrantManager,
            auditLog = auditLogDao,
            clockMs = { nowMs },
            targetResolver = targetResolver
        )
        val notesReadTool = CapturingTool(NotesVaultTool.StandardNotesRead(noteDao, auditLogDao))
        val notesSearchTool = CapturingTool(
            NotesSearchTool(
                noteStorage = noteDao,
                permissionEvaluator = permissionManager,
                auditLog = auditLogDao,
                clock = { nowMs }
            )
        )
        val safReadTool = CapturingTool(
            object : NavaTool {
                override val metadata: ToolMetadata = ToolMetadata(
                    name = AutomationToolNames.SAF_READ,
                    displayNameKey = "tool_saf_read",
                    description = "SAF read test double",
                    category = ToolCategory.NOTES_FILES,
                    requiredCapability = AtomicCapability.DATA_READ,
                    supportsUnattendedRule = true
                )

                override suspend fun execute(
                    context: ToolExecutionContext,
                    arguments: Map<String, Tainted<SlotValueAst>>
                ): ToolResult {
                    return ToolResult.Success(
                        message = UserMessage(MessageKey.ROUTINE_EXECUTED),
                        outputValues = mapOf("target" to context.targetId)
                    )
                }
            }
        )
        val registry = ToolRegistry(listOf(notesReadTool, notesSearchTool, safReadTool))
        val notificationBridge = RecordingNotificationBridge()
        val executor = RoutineExecutor(
            ruleGrantPort = ruleGrantManager,
            securityFirewall = firewall,
            toolRegistry = registry,
            auditLog = auditLogDao,
            notificationBridge = notificationBridge,
            scheduler = NoOpScheduler(),
            permissionEvaluator = permissionManager,
            targetResolver = targetResolver
        )

        return Harness(
            keyProvider = keyProvider,
            store = store,
            permissionManager = permissionManager,
            ruleGrantManager = ruleGrantManager,
            auditLogDao = auditLogDao,
            noteDao = noteDao,
            firewall = firewall,
            notesReadTool = notesReadTool,
            notesSearchTool = notesSearchTool,
            safReadTool = safReadTool,
            notificationBridge = notificationBridge,
            executor = executor
        )
    }

    @Test
    fun notesReadAndNotesSearchEnforceDisabledPromptCardBiometricAndAutoProfiles() = runBlocking {
        val nowMs = 1_760_000_000_000L
        val nowSec = nowMs / 1000L
        val h = createHarness(nowMs)

        h.noteDao.saveNote(
            StoredNote(
                noteId = "secret_note",
                title = "Medical Notes",
                body = "Private prescription details",
                updatedEpochSec = nowSec
            )
        )

        h.ruleGrantManager.createPendingRule(
            ruleId = "rule_notes_read",
            triggerSpec = RuleTriggerSpec("TIME_DAILY", mapOf("hour" to "8", "minute" to "0")),
            staticActions = listOf(
                RuleActionSpec(
                    toolName = AutomationToolNames.NOTES_READ,
                    requiredCapability = AtomicCapability.DATA_READ,
                    staticArguments = mapOf("note_id" to "secret_note")
                )
            ),
            nowEpochSec = nowSec
        )
        h.ruleGrantManager.approveAndSealRule("rule_notes_read", nowSec)

        h.ruleGrantManager.createPendingRule(
            ruleId = "rule_notes_search",
            triggerSpec = RuleTriggerSpec("TIME_DAILY", mapOf("hour" to "8", "minute" to "5")),
            staticActions = listOf(
                RuleActionSpec(
                    toolName = AutomationToolNames.NOTES_SEARCH,
                    requiredCapability = AtomicCapability.DATA_READ,
                    staticArguments = mapOf("query" to "prescription")
                )
            ),
            nowEpochSec = nowSec
        )
        h.ruleGrantManager.approveAndSealRule("rule_notes_search", nowSec)

        // 1. Default-Deny (DISABLED) on nava.notes with notes_read -> Denied
        val defaultLevel = h.permissionManager.evaluateCapability(ToolTargetIds.NOTES, AtomicCapability.DATA_READ)
        assertEquals(ConfirmationLevel.DISABLED, defaultLevel)
        val outcome1 = h.executor.executeRule("rule_notes_read", nowMs, "en")
        assertTrue("Expected Denied under Default-Deny, got $outcome1", outcome1 is RoutineExecutionOutcome.Denied)
        assertEquals(SecurityFirewall.DECISION_PERMISSION_DENIED, (outcome1 as RoutineExecutionOutcome.Denied).reasonCode)
        assertTrue("Tool must not execute when DISABLED", h.notesReadTool.capturedTargetIds.isEmpty())
        val auditEntries1 = h.auditLogDao.queryRecent(10)
        assertTrue(
            "Audit log must record PERMISSION_DENIED with tool and resolved target",
            auditEntries1.any {
                it.decision == SecurityFirewall.DECISION_PERMISSION_DENIED &&
                    it.toolName == AutomationToolNames.NOTES_READ &&
                    it.targetId == ToolTargetIds.NOTES
            }
        )

        // 2. Biometric High-Security (BIOMETRIC) on nava.notes with notes_read -> EscalatedToInteractive(requiresBiometric=true)
        h.permissionManager.assignTargetToProfile(
            ToolTargetIds.NOTES,
            PermissionProfile.BIOMETRIC_HIGH_SECURITY_PROFILE_ID
        )
        val outcome2 = h.executor.executeRule("rule_notes_read", nowMs + 1000L, "en")
        assertTrue("Expected EscalatedToInteractive, got $outcome2", outcome2 is RoutineExecutionOutcome.EscalatedToInteractive)
        assertTrue((outcome2 as RoutineExecutionOutcome.EscalatedToInteractive).requiresBiometric)
        assertTrue("Tool must not execute when BIOMETRIC", h.notesReadTool.capturedTargetIds.isEmpty())
        assertTrue(h.notificationBridge.interactives.last().requiresBiometric)

        // 3. Biometric High-Security (BIOMETRIC) on nava.notes with notes_search -> EscalatedToInteractive(requiresBiometric=true)
        val outcome3 = h.executor.executeRule("rule_notes_search", nowMs + 2000L, "en")
        assertTrue("Expected EscalatedToInteractive, got $outcome3", outcome3 is RoutineExecutionOutcome.EscalatedToInteractive)
        assertTrue((outcome3 as RoutineExecutionOutcome.EscalatedToInteractive).requiresBiometric)
        assertTrue("notes_search must not execute when BIOMETRIC", h.notesSearchTool.capturedTargetIds.isEmpty())

        // 4. Safe Draft (PROMPT_CARD for DATA_READ) on nava.notes -> EscalatedToInteractive(requiresBiometric=false)
        h.permissionManager.assignTargetToProfile(
            ToolTargetIds.NOTES,
            PermissionProfile.SAFE_DRAFT_PROFILE_ID
        )
        val outcome4 = h.executor.executeRule("rule_notes_read", nowMs + 3000L, "en")
        assertTrue("Expected EscalatedToInteractive for PROMPT_CARD, got $outcome4", outcome4 is RoutineExecutionOutcome.EscalatedToInteractive)
        assertFalse((outcome4 as RoutineExecutionOutcome.EscalatedToInteractive).requiresBiometric)
        val outcome4b = h.executor.executeRule("rule_notes_search", nowMs + 3500L, "en")
        assertTrue("Expected EscalatedToInteractive for PROMPT_CARD, got $outcome4b", outcome4b is RoutineExecutionOutcome.EscalatedToInteractive)
        assertFalse((outcome4b as RoutineExecutionOutcome.EscalatedToInteractive).requiresBiometric)

        // 5. Trusted System Automation (AUTO for DATA_READ) -> Executed with resolved targetId
        h.permissionManager.assignTargetToProfile(
            ToolTargetIds.NOTES,
            PermissionProfile.TRUSTED_SYSTEM_PROFILE_ID
        )
        val outcome5 = h.executor.executeRule("rule_notes_read", nowMs + 4000L, "en")
        assertTrue("Expected Executed under AUTO, got $outcome5", outcome5 is RoutineExecutionOutcome.Executed)
        assertEquals(listOf(ToolTargetIds.NOTES), h.notesReadTool.capturedTargetIds)

        val outcome5b = h.executor.executeRule("rule_notes_search", nowMs + 4500L, "en")
        assertTrue("Expected Executed under AUTO, got $outcome5b", outcome5b is RoutineExecutionOutcome.Executed)
        assertEquals(listOf(ToolTargetIds.NOTES), h.notesSearchTool.capturedTargetIds)

        val stepAudits = h.auditLogDao.queryRecent(20)
        assertTrue(
            "Per-step audit entry must record resolved targetId nava.notes",
            stepAudits.any {
                it.toolName == AutomationToolNames.NOTES_READ &&
                    it.targetId == ToolTargetIds.NOTES &&
                    it.decision == "SUCCESS"
            }
        )

        // 6. Revoking nava.notes back to Default-Deny immediately denies previously approved routine
        h.permissionManager.assignTargetToProfile(
            ToolTargetIds.NOTES,
            PermissionProfile.DEFAULT_DENY_PROFILE_ID
        )
        val outcome6 = h.executor.executeRule("rule_notes_read", nowMs + 5000L, "en")
        assertTrue("Expected Denied after revocation, got $outcome6", outcome6 is RoutineExecutionOutcome.Denied)
        assertEquals(SecurityFirewall.DECISION_PERMISSION_DENIED, (outcome6 as RoutineExecutionOutcome.Denied).reasonCode)
        assertEquals(1, h.notesReadTool.capturedTargetIds.size)
    }

    @Test
    fun safPerDirectoryTargetAndMissingTreeUriFailClosed() = runBlocking {
        val nowMs = 1_760_000_100_000L
        val nowSec = nowMs / 1000L
        val h = createHarness(nowMs)
        val treeUri = "content://com.android.externalstorage.documents/tree/primary%3AWork"
        val safTarget = ToolTargetIds.forSafTree(treeUri)

        h.ruleGrantManager.createPendingRule(
            ruleId = "rule_saf_read",
            triggerSpec = RuleTriggerSpec("TIME_DAILY", mapOf("hour" to "9", "minute" to "0")),
            staticActions = listOf(
                RuleActionSpec(
                    toolName = AutomationToolNames.SAF_READ,
                    requiredCapability = AtomicCapability.DATA_READ,
                    staticArguments = mapOf("tree_uri" to treeUri)
                )
            ),
            nowEpochSec = nowSec
        )
        h.ruleGrantManager.approveAndSealRule("rule_saf_read", nowSec)

        // Denied by default
        assertTrue(h.executor.executeRule("rule_saf_read", nowMs, "en") is RoutineExecutionOutcome.Denied)

        // Grant only the exact SAF directory target
        h.permissionManager.assignTargetToProfile(safTarget, PermissionProfile.TRUSTED_SYSTEM_PROFILE_ID)
        val okOutcome = h.executor.executeRule("rule_saf_read", nowMs + 1000L, "en")
        assertTrue("Expected Executed for granted SAF directory, got $okOutcome", okOutcome is RoutineExecutionOutcome.Executed)
        assertEquals(listOf(safTarget), h.safReadTool.capturedTargetIds)

        // Missing tree_uri must fail closed even if system.saf is granted
        h.permissionManager.assignTargetToProfile(ToolTargetIds.SAF, PermissionProfile.TRUSTED_SYSTEM_PROFILE_ID)
        h.ruleGrantManager.createPendingRule(
            ruleId = "rule_saf_missing_uri",
            triggerSpec = RuleTriggerSpec("TIME_DAILY", mapOf("hour" to "9", "minute" to "5")),
            staticActions = listOf(
                RuleActionSpec(
                    toolName = AutomationToolNames.SAF_READ,
                    requiredCapability = AtomicCapability.DATA_READ,
                    staticArguments = emptyMap()
                )
            ),
            nowEpochSec = nowSec
        )
        h.ruleGrantManager.approveAndSealRule("rule_saf_missing_uri", nowSec)
        val missingUriOutcome = h.executor.executeRule("rule_saf_missing_uri", nowMs + 2000L, "en")
        assertTrue("Missing SAF tree_uri must fail closed with Denied, got $missingUriOutcome", missingUriOutcome is RoutineExecutionOutcome.Denied)
    }

    @Test
    fun multiActionPrecedencePrefersDisabledOverPromptAndBiometricOverPrompt() = runBlocking {
        val nowMs = 1_760_000_200_000L
        val nowSec = nowMs / 1000L
        val h = createHarness(nowMs)
        val treeUri = "content://com.android.externalstorage.documents/tree/primary%3ASecret"
        val safTarget = ToolTargetIds.forSafTree(treeUri)

        h.ruleGrantManager.createPendingRule(
            ruleId = "rule_multi",
            triggerSpec = RuleTriggerSpec("TIME_DAILY", mapOf("hour" to "10", "minute" to "0")),
            staticActions = listOf(
                RuleActionSpec(
                    toolName = AutomationToolNames.NOTES_READ,
                    requiredCapability = AtomicCapability.DATA_READ
                ),
                RuleActionSpec(
                    toolName = AutomationToolNames.SAF_READ,
                    requiredCapability = AtomicCapability.DATA_READ,
                    staticArguments = mapOf("tree_uri" to treeUri)
                )
            ),
            nowEpochSec = nowSec
        )
        h.ruleGrantManager.approveAndSealRule("rule_multi", nowSec)

        // Action 1 PROMPT_CARD + Action 2 DISABLED -> Denied
        h.permissionManager.assignTargetToProfile(ToolTargetIds.NOTES, PermissionProfile.SAFE_DRAFT_PROFILE_ID)
        val denied = h.executor.executeRule("rule_multi", nowMs, "en")
        assertTrue("DISABLED action must override PROMPT_CARD, got $denied", denied is RoutineExecutionOutcome.Denied)

        // Action 1 PROMPT_CARD + Action 2 BIOMETRIC -> EscalatedToInteractive(requiresBiometric=true)
        h.permissionManager.assignTargetToProfile(safTarget, PermissionProfile.BIOMETRIC_HIGH_SECURITY_PROFILE_ID)
        val bio = h.executor.executeRule("rule_multi", nowMs + 1000L, "en")
        assertTrue("BIOMETRIC action must override PROMPT_CARD, got $bio", bio is RoutineExecutionOutcome.EscalatedToInteractive)
        assertTrue((bio as RoutineExecutionOutcome.EscalatedToInteractive).requiresBiometric)
    }

    @Test
    fun lockedDeviceColdPermissionCacheFailsClosed() = runBlocking {
        val nowMs = 1_760_000_300_000L
        val nowSec = nowMs / 1000L
        val h = createHarness(nowMs)

        h.ruleGrantManager.createPendingRule(
            ruleId = "rule_locked",
            triggerSpec = RuleTriggerSpec("TIME_DAILY", mapOf("hour" to "11", "minute" to "0")),
            staticActions = listOf(
                RuleActionSpec(
                    toolName = AutomationToolNames.NOTES_READ,
                    requiredCapability = AtomicCapability.DATA_READ
                )
            ),
            nowEpochSec = nowSec
        )
        val approved = h.ruleGrantManager.approveAndSealRule("rule_locked", nowSec)

        // Fresh cold PermissionProfileManager with locked keystore -> must fail closed (Denied)
        val coldPermissionManager = PermissionProfileManager(store = h.store, clockEpochSec = { nowSec })
        val coldFirewall = SecurityFirewall(
            permissionEvaluator = coldPermissionManager,
            ruleGrantManager = h.ruleGrantManager,
            auditLog = h.auditLogDao,
            clockMs = { nowMs }
        )
        h.keyProvider.deviceLocked = true
        val decision = coldFirewall.authorizeRuleExecution(approved)
        assertTrue("Locked-device cold cache must fail closed with Denied, got $decision", decision is com.nava.domain.security.FirewallDecision.Denied)
    }
}
