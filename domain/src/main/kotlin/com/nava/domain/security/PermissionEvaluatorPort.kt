package com.nava.domain.security

/**
 * Batched permission mutation saving zero or more custom [profilesToSave] and updating
 * zero or more target-to-profile [targetAssignments] (`targetId -> profileId`) atomically.
 */
data class BulkPermissionUpdate(
    val profilesToSave: List<PermissionProfile> = emptyList(),
    val targetAssignments: Map<String, String> = emptyMap()
)

/**
 * Port managing orthogonal [PermissionProfile] definitions and target assignments.
 */
interface PermissionEvaluatorPort {
    /**
     * Resolves the [PermissionProfile] bound to [targetId], returning
     * [PermissionProfile.defaultDeny] if [targetId] has never been explicitly granted access.
     */
    suspend fun getProfileForTarget(targetId: String): PermissionProfile

    /** Evaluates the current confirmation gate for [capability] on [targetId]. */
    suspend fun evaluateCapability(targetId: String, capability: AtomicCapability): ConfirmationLevel

    suspend fun listProfiles(): List<PermissionProfile>

    suspend fun saveProfile(profile: PermissionProfile)

    suspend fun assignTargetToProfile(targetId: String, profileId: String)

    /**
     * Atomically saves [update.profilesToSave] and applies [update.targetAssignments] in a single
     * storage transaction. Default implementation falls back to sequential calls for test doubles.
     */
    suspend fun applyBulkUpdate(update: BulkPermissionUpdate) {
        for (profile in update.profilesToSave) {
            saveProfile(profile)
        }
        for ((targetId, profileId) in update.targetAssignments) {
            assignTargetToProfile(targetId, profileId)
        }
    }

    suspend fun deleteProfile(profileId: String)
}
