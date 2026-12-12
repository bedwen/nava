package com.nava.domain.security

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class CanonicalToolTargetResolverTest {

    private class FakePermissionEvaluator(
        private val bindings: MutableMap<String, PermissionProfile> = LinkedHashMap(),
        private val throwOnLookup: Boolean = false
    ) : PermissionEvaluatorPort {
        override suspend fun getProfileForTarget(targetId: String): PermissionProfile {
            if (throwOnLookup) throw IllegalStateException("Keystore locked")
            return bindings[targetId] ?: PermissionProfile.defaultDeny()
        }

        override suspend fun evaluateCapability(
            targetId: String,
            capability: AtomicCapability
        ): ConfirmationLevel = getProfileForTarget(targetId).levelFor(capability)

        override suspend fun listProfiles(): List<PermissionProfile> {
            if (throwOnLookup) throw IllegalStateException("Keystore locked")
            val defaultDenyTargets = bindings.entries
                .filter { it.value.id == PermissionProfile.DEFAULT_DENY_PROFILE_ID }
                .map { it.key }
                .toSet()
            return listOf(
                PermissionProfile.defaultDeny().copy(assignedTargets = defaultDenyTargets),
                PermissionProfile.trustedSystemAutomation(),
                PermissionProfile.safeDraftAndCommunication(),
                PermissionProfile.biometricHighSecurity()
            )
        }

        override suspend fun saveProfile(profile: PermissionProfile) {}
        override suspend fun assignTargetToProfile(targetId: String, profileId: String) {}
        override suspend fun deleteProfile(profileId: String) {}
    }

    @Test
    fun resolvesAllStaticCanonicalToolsDeterministically() = runBlocking {
        val resolver = CanonicalToolTargetResolver()

        val expected = mapOf(
            "set_alarm" to "system.clock",
            "set_timer" to "system.clock",
            "schedule_reminder" to "nava.reminders",
            "cancel_reminder" to "nava.reminders",
            "calendar_query" to "system.calendar",
            "calendar_create" to "system.calendar",
            "calendar_modify" to "system.calendar",
            "notes_read" to "nava.notes",
            "notes_create" to "nava.notes",
            "notes_delete" to "nava.notes",
            "notes_search" to "nava.notes",
            "vault_read" to "nava.vault",
            "vault_write" to "nava.vault",
            "vault_delete" to "nava.vault",
            "create_sms_draft" to "system.sms",
            "dial_call" to "system.phone",
            "place_call" to "system.phone",
            "summarize_notifications" to "system.notifications",
            "create_notification_watcher" to "system.notifications",
            "manage_notification_watchers" to "system.notifications",
            "modify_notification_watcher" to "system.notifications",
            "daily_briefing" to "system.notifications",
            "set_dnd" to "system.audio_dnd",
            "set_volume" to "system.audio_dnd",
            "propose_routine" to "nava.routines",
            "remember_fact" to "nava.memory",
            "recall_facts" to "nava.memory",
            "forget_fact" to "nava.memory",
            "set_flashlight" to "system.flashlight",
            "media_control" to "system.media",
            "open_settings_panel" to "system.settings_panel"
        )

        for ((toolName, targetId) in expected) {
            assertEquals("Mismatch for $toolName", targetId, resolver.resolveTargetId(toolName, emptyMap()))
            assertEquals(
                "Case-insensitive mismatch for $toolName",
                targetId,
                resolver.resolveTargetId("  ${toolName.uppercase()}  ", emptyMap())
            )
        }
    }

    @Test
    fun safToolsResolvePerDirectoryTreeUriAndFailClosedWhenMissing() = runBlocking {
        val resolver = CanonicalToolTargetResolver()
        val uri = "content://com.android.externalstorage.documents/tree/primary%3ADocs"

        assertEquals("saf:$uri", resolver.resolveTargetId("saf_read", mapOf("tree_uri" to uri)))
        assertEquals("saf:$uri", resolver.resolveTargetId("saf_write", mapOf("treeUri" to uri)))
        assertEquals("saf:$uri", resolver.resolveTargetId("saf_delete", mapOf("uri" to uri)))

        assertNull(resolver.resolveTargetId("saf_read", emptyMap()))
        assertNull(resolver.resolveTargetId("saf_write", mapOf("tree_uri" to "   ")))
        assertNull(resolver.resolveTargetId("saf_delete", mapOf("tree_uri" to "content://bad\u0000uri")))
    }

    @Test
    fun launchAppResolvesExplicitlyBoundPackageAndFallsBackToSystemAppLaunch() = runBlocking {
        val boundPkg = "com.example.bank"
        val blockedPkg = "com.example.blocked"
        val unboundPkg = "com.example.calc"
        val evaluator = FakePermissionEvaluator(
            bindings = linkedMapOf(
                boundPkg to PermissionProfile.biometricHighSecurity(),
                blockedPkg to PermissionProfile.defaultDeny()
            )
        )
        val resolver = CanonicalToolTargetResolver(
            permissionEvaluator = evaluator,
            packageResolver = { candidate ->
                when (candidate) {
                    "Bank" -> boundPkg
                    "Blocked" -> blockedPkg
                    "Calc" -> unboundPkg
                    else -> null
                }
            }
        )

        assertEquals(boundPkg, resolver.resolveTargetId("launch_app", mapOf("app_name" to "Bank")))
        assertEquals(blockedPkg, resolver.resolveTargetId("launch_app", mapOf("app_name" to "Blocked")))
        assertEquals("system.app_launch", resolver.resolveTargetId("launch_app", mapOf("app_name" to "Calc")))
        assertEquals("system.app_launch", resolver.resolveTargetId("launch_app", emptyMap()))
    }

    @Test
    fun launchAppKeepsPackageTargetOnLockedStoreErrorToFailClosed() = runBlocking {
        val lockedEvaluator = FakePermissionEvaluator(throwOnLookup = true)
        val resolver = CanonicalToolTargetResolver(
            permissionEvaluator = lockedEvaluator,
            packageResolver = { "com.example.locked" }
        )

        assertEquals(
            "com.example.locked",
            resolver.resolveTargetId("launch_app", mapOf("app_name" to "Locked"))
        )
    }

    @Test
    fun unknownBlankOrNullCharToolsFailClosed() = runBlocking {
        val resolver = CanonicalToolTargetResolver()
        assertNull(resolver.resolveTargetId("", emptyMap()))
        assertNull(resolver.resolveTargetId("   ", emptyMap()))
        assertNull(resolver.resolveTargetId("unknown_tool", emptyMap()))
        assertNull(resolver.resolveTargetId("notes_read\u0000", emptyMap()))
    }
}
