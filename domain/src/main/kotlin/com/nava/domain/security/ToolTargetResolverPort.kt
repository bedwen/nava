package com.nava.domain.security

import java.util.Locale
import kotlinx.coroutines.CancellationException

/**
 * Deterministic resolver mapping a canonical tool name and its raw string arguments
 * to the canonical target ID evaluated against [PermissionEvaluatorPort].
 *
 * Returning `null` (or a blank string) means the target could not be resolved;
 * callers MUST fail closed and treat the capability as [ConfirmationLevel.DISABLED].
 */
fun interface ToolTargetResolverPort {
    suspend fun resolveTargetId(toolName: String, rawArguments: Map<String, String>): String?
}

/**
 * Shared deterministic tool-to-target resolver used across interactive execution
 * (`NavaHubViewModel`) and unattended routine authorization (`SecurityFirewall`,
 * `RoutineExecutor`).
 *
 * Security invariants:
 * - Resolves identical target IDs for every canonical tool, including per-directory
 *   `saf:<treeUri>` targets and per-package app launch targets.
 * - Fails closed (returns `null`) for unknown tool names, blank tool names, missing/blank
 *   SAF tree URIs, or inputs containing embedded null characters.
 * - Never downgrades a locked-device or keystore error into an allow fallback.
 */
class CanonicalToolTargetResolver(
    private val permissionEvaluator: PermissionEvaluatorPort? = null,
    private val packageResolver: (suspend (String) -> String?)? = null
) : ToolTargetResolverPort {

    override suspend fun resolveTargetId(
        toolName: String,
        rawArguments: Map<String, String>
    ): String? {
        if (toolName.isBlank() || NULL_CHAR in toolName) {
            return null
        }
        val normalized = toolName.trim().lowercase(Locale.ROOT)
        STATIC_TOOL_TARGETS[normalized]?.let { return it }

        return when (normalized) {
            TOOL_LAUNCH_APP -> resolveLaunchAppTarget(rawArguments)
            TOOL_SAF_READ,
            TOOL_SAF_WRITE,
            TOOL_SAF_DELETE -> resolveSafTarget(rawArguments)
            else -> null
        }
    }

    private suspend fun resolveLaunchAppTarget(rawArguments: Map<String, String>): String? {
        val candidates = ArrayList<String>(3)
        for (key in LAUNCH_APP_ARG_KEYS) {
            val raw = rawArguments[key]?.trim()
            if (!raw.isNullOrEmpty()) {
                if (NULL_CHAR in raw) {
                    return null
                }
                candidates.add(raw)
            }
        }

        var resolvedPkg: String? = null
        if (packageResolver != null) {
            for (candidate in candidates) {
                val resolved = try {
                    packageResolver.invoke(candidate)?.trim()?.takeIf { it.isNotEmpty() }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    null
                }
                if (resolved != null) {
                    if (NULL_CHAR in resolved) {
                        return null
                    }
                    resolvedPkg = resolved
                    break
                }
            }
        }
        if (resolvedPkg == null) {
            resolvedPkg = candidates.firstOrNull()
        }

        if (resolvedPkg != null) {
            val evaluator = permissionEvaluator
            if (evaluator != null) {
                val isExplicitlyBound = try {
                    val profile = evaluator.getProfileForTarget(resolvedPkg)
                    if (profile.id != PermissionProfile.DEFAULT_DENY_PROFILE_ID) {
                        true
                    } else {
                        val allProfiles = evaluator.listProfiles()
                        val defaultDeny = allProfiles.firstOrNull {
                            it.id == PermissionProfile.DEFAULT_DENY_PROFILE_ID
                        }
                        defaultDeny?.assignedTargets?.contains(resolvedPkg) == true
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: Exception) {
                    // Fail closed on transient keystore/store unavailability by keeping the
                    // package target rather than falling back to system.app_launch.
                    return resolvedPkg
                }
                if (isExplicitlyBound) {
                    return resolvedPkg
                }
            }
        }

        return TARGET_APP_LAUNCH
    }

    private fun resolveSafTarget(rawArguments: Map<String, String>): String? {
        val treeUri = (rawArguments["tree_uri"] ?: rawArguments["treeUri"] ?: rawArguments["uri"])
            ?.trim()
        if (treeUri.isNullOrEmpty() || NULL_CHAR in treeUri) {
            return null
        }
        return "$SAF_TARGET_PREFIX$treeUri"
    }

    companion object {
        const val UNKNOWN_TARGET_ID: String = "unknown_target"

        private const val NULL_CHAR: Char = '\u0000'
        private const val SAF_TARGET_PREFIX: String = "saf:"

        private const val TOOL_LAUNCH_APP: String = "launch_app"
        private const val TOOL_SAF_READ: String = "saf_read"
        private const val TOOL_SAF_WRITE: String = "saf_write"
        private const val TOOL_SAF_DELETE: String = "saf_delete"

        private const val TARGET_CLOCK: String = "system.clock"
        private const val TARGET_CALENDAR: String = "system.calendar"
        private const val TARGET_NOTES: String = "nava.notes"
        private const val TARGET_VAULT: String = "nava.vault"
        private const val TARGET_SMS: String = "system.sms"
        private const val TARGET_PHONE: String = "system.phone"
        private const val TARGET_AUDIO_DND: String = "system.audio_dnd"
        private const val TARGET_APP_LAUNCH: String = "system.app_launch"
        private const val TARGET_NOTIFICATIONS: String = "system.notifications"
        private const val TARGET_ROUTINES: String = "nava.routines"
        private const val TARGET_REMINDERS: String = "nava.reminders"
        private const val TARGET_MEMORY: String = "nava.memory"
        private const val TARGET_FLASHLIGHT: String = "system.flashlight"
        private const val TARGET_MEDIA: String = "system.media"
        private const val TARGET_SETTINGS_PANEL: String = "system.settings_panel"

        private val LAUNCH_APP_ARG_KEYS: List<String> = listOf("package_name", "app_name", "target")

        private val STATIC_TOOL_TARGETS: Map<String, String> = linkedMapOf(
            // Clock
            "set_alarm" to TARGET_CLOCK,
            "set_timer" to TARGET_CLOCK,

            // Reminders
            "schedule_reminder" to TARGET_REMINDERS,
            "cancel_reminder" to TARGET_REMINDERS,

            // Calendar
            "calendar_query" to TARGET_CALENDAR,
            "calendar_create" to TARGET_CALENDAR,
            "calendar_modify" to TARGET_CALENDAR,

            // Standard Notes
            "notes_read" to TARGET_NOTES,
            "notes_create" to TARGET_NOTES,
            "notes_delete" to TARGET_NOTES,
            "notes_search" to TARGET_NOTES,

            // Nava Secure Vault
            "vault_read" to TARGET_VAULT,
            "vault_write" to TARGET_VAULT,
            "vault_delete" to TARGET_VAULT,

            // Communication & Notifications
            "create_sms_draft" to TARGET_SMS,
            "dial_call" to TARGET_PHONE,
            "place_call" to TARGET_PHONE,
            "summarize_notifications" to TARGET_NOTIFICATIONS,
            "create_notification_watcher" to TARGET_NOTIFICATIONS,
            "manage_notification_watchers" to TARGET_NOTIFICATIONS,
            "modify_notification_watcher" to TARGET_NOTIFICATIONS,
            "daily_briefing" to TARGET_NOTIFICATIONS,

            // Audio & DND
            "set_dnd" to TARGET_AUDIO_DND,
            "set_volume" to TARGET_AUDIO_DND,

            // Routines
            "propose_routine" to TARGET_ROUTINES,

            // Personal Memory
            "remember_fact" to TARGET_MEMORY,
            "recall_facts" to TARGET_MEMORY,
            "forget_fact" to TARGET_MEMORY,

            // Device Controls
            "set_flashlight" to TARGET_FLASHLIGHT,
            "media_control" to TARGET_MEDIA,
            "open_settings_panel" to TARGET_SETTINGS_PANEL
        )
    }
}
