package com.nava.core.security.policy

import com.nava.core.security.crypto.KeyUnavailability
import com.nava.core.security.crypto.SecureMemory
import com.nava.core.security.storage.DecryptedRow
import com.nava.core.security.storage.EncryptedSqliteStore
import com.nava.core.security.storage.EncryptedTableSchema
import com.nava.core.security.storage.EncryptedUpsertRequest
import com.nava.core.security.storage.RawRowFingerprint
import com.nava.core.security.storage.StructuredPayloadCodec
import com.nava.domain.security.AtomicCapability
import com.nava.domain.security.BulkPermissionUpdate
import com.nava.domain.security.ConfirmationLevel
import com.nava.domain.security.PermissionEvaluatorPort
import com.nava.domain.security.PermissionProfile
import com.nava.domain.security.PermissionProfilePreset
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Default-Deny orthogonal [PermissionProfile] manager persisted in [EncryptedSqliteStore].
 *
 * Security invariants (PLAN.md Section 5.1 & Iron Law 5):
 * - Every unknown, blank, or unassigned target resolves to [PermissionProfile.defaultDeny].
 * - Built-in presets in [PermissionProfile.IMMUTABLE_PRESET_IDS] are always available and can
 *   never be overwritten, modified, or deleted.
 * - Deleting a custom profile automatically resets all targets bound to it back to Default-Deny.
 */
class PermissionProfileManager(
    private val store: EncryptedSqliteStore,
    private val clockEpochSec: () -> Long = { System.currentTimeMillis() / 1000L }
) : PermissionEvaluatorPort {

    private val policyMutex = Mutex()

    /**
     * Last profile successfully resolved from [store] per target, used ONLY when the
     * `nava_db_master_key` is transiently unavailable (device locked,
     * `setUnlockedDeviceRequired(true)`). Without it, every background caller (notification
     * listener, routines) silently resolved to Default-Deny while the screen was locked.
     *
     * Every mutation goes through this manager, so entries can never be stale relative to the
     * database: each successful write bumps [resolutionCacheVersion] and clears the cache.
     * A cache miss while locked still fails closed (the original exception propagates).
     */
    private val lastKnownProfileByTarget = ConcurrentHashMap<String, PermissionProfile>()
    private val verifiedMetadataByTarget = ConcurrentHashMap<String, VerifiedCacheEntry>()
    private val resolutionCacheVersion = AtomicLong(0L)
    private val hasWarmedOnce = AtomicBoolean(false)

    /**
     * Writer-only records updated under [policyMutex] right after each database write. Readers
     * never write them, so a stale copy that an in-flight reader briefly publishes to
     * [lastKnownProfileByTarget] can never shadow a completed reassignment, profile edit, or
     * profile deletion for a locked-device read. Deleted profiles map to Default-Deny.
     */
    private val lastWrittenBindingByTarget = ConcurrentHashMap<String, String>()
    private val lastWrittenProfileById = ConcurrentHashMap<String, PermissionProfile>()

    /**
     * Locked-device fallback: newest writer-recorded binding wins over any reader-published copy,
     * and the profile content is always replaced by the newest writer-recorded version of that id.
     * Returns null (fail closed) when the decision cannot be reconstructed.
     */
    private fun lockedDeviceFallback(targetId: String): PermissionProfile? {
        val writtenProfileId = lastWrittenBindingByTarget[targetId]
        val base = if (writtenProfileId != null) {
            builtInPresets[writtenProfileId]
                ?: lastWrittenProfileById[writtenProfileId]
                ?: lastKnownProfileByTarget[targetId]?.takeIf { it.id == writtenProfileId }
        } else {
            lastKnownProfileByTarget[targetId]
        } ?: return null
        return lastWrittenProfileById[base.id] ?: base
    }

    private val builtInPresets: Map<String, PermissionProfile> = linkedMapOf(
        PermissionProfile.DEFAULT_DENY_PROFILE_ID to PermissionProfile.defaultDeny(),
        PermissionProfile.NOTIFICATION_SUMMARY_PROFILE_ID to PermissionProfile.notificationSummaryOnly(),
        PermissionProfile.SAFE_DRAFT_PROFILE_ID to PermissionProfile.safeDraftAndCommunication(),
        PermissionProfile.TRUSTED_SYSTEM_PROFILE_ID to PermissionProfile.trustedSystemAutomation(),
        PermissionProfile.BIOMETRIC_HIGH_SECURITY_PROFILE_ID to PermissionProfile.biometricHighSecurity()
    )

    override suspend fun getProfileForTarget(targetId: String): PermissionProfile {
        if (targetId.isBlank() || NULL_CHAR in targetId) {
            return PermissionProfile.defaultDeny()
        }
        val cachedProfile = lastKnownProfileByTarget[targetId]
        val cachedMeta = verifiedMetadataByTarget[targetId]
        if (cachedProfile != null && cachedMeta != null && cachedMeta.profile == cachedProfile) {
            val versionBeforeCheck = resolutionCacheVersion.get()
            if (verifyCacheEntryAgainstStore(cachedMeta) &&
                resolutionCacheVersion.get() == versionBeforeCheck
            ) {
                warmResolutionCacheIfCold(versionBeforeCheck)
                return cachedProfile
            }
        }

        var attempt = 0
        while (true) {
            val versionAtStart = resolutionCacheVersion.get()
            val resolvedEntry = try {
                resolveProfileWithMetaFromStore(targetId)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Exception) {
                if (KeyUnavailability.isTransient(e)) {
                    lockedDeviceFallback(targetId)?.let { return it }
                }
                throw e
            }
            val resolved = resolvedEntry.profile
            // Publish, then re-check: if a mutation landed while this read was in flight, retract
            // exactly the value we published and re-read. Every interleaving ends with the newest
            // decision cached, or no entry (fail closed) - never a stale ALLOW.
            lastKnownProfileByTarget.put(targetId, resolved)
            if (resolutionCacheVersion.get() == versionAtStart) {
                verifiedMetadataByTarget[targetId] = resolvedEntry
                warmResolutionCacheIfCold(versionAtStart)
                return resolved
            }
            lastKnownProfileByTarget.remove(targetId, resolved)
            attempt++
            if (attempt >= MAX_CACHE_PUBLISH_ATTEMPTS) {
                return resolved
            }
        }
    }

    /**
     * Verifies a cached target resolution against raw on-disk row fingerprints (`rowId` + SHA-256
     * of `payloadBlob`) without invoking Keystore or AES-GCM decryption. Any mismatch causes the
     * caller to fall through to [resolveProfileWithMetaFromStore] so tampered or swapped rows
     * propagate `AEADBadTagException`.
     */
    private suspend fun verifyCacheEntryAgainstStore(meta: VerifiedCacheEntry): Boolean {
        val actualBindingFp = store.findRawRowFingerprintByBlindIndex(
            tableName = EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS,
            lookupHmac = meta.bindingLookupHmac
        )
        if (actualBindingFp != meta.bindingFingerprint) {
            return false
        }
        val expectedProfileHmac = meta.customProfileLookupHmac
        if (expectedProfileHmac != null) {
            val actualProfileFp = store.findRawRowFingerprintByBlindIndex(
                tableName = EncryptedTableSchema.TABLE_PERMISSION_PROFILES,
                lookupHmac = expectedProfileHmac
            )
            if (actualProfileFp != meta.customProfileFingerprint) {
                return false
            }
        }
        return true
    }

    /**
     * Single-pass O(B + P) cold-start loader: decrypts `TABLE_PERMISSION_PROFILES` and
     * `TABLE_PERMISSION_TARGET_BINDINGS` once per process so targets first seen while locked are
     * evaluated against the user's choice and unlocked reads hit the verified cache immediately.
     */
    private suspend fun warmResolutionCacheIfCold(version: Long) {
        if (hasWarmedOnce.get()) return
        val profileSnapshot = HashMap<String, PermissionProfile>()
        val verifiedSnapshot = HashMap<String, VerifiedCacheEntry>()
        try {
            val customProfileRows = store.listAllDecryptedWithFingerprints(
                EncryptedTableSchema.TABLE_PERMISSION_PROFILES
            )
            val customProfilesById = try {
                val map = HashMap<String, DecodedProfileWithMeta>(customProfileRows.size)
                for (entry in customProfileRows) {
                    val decoded = decodeProfileAndZeroize(entry.row)
                    if (decoded.id in PermissionProfile.IMMUTABLE_PRESET_IDS) {
                        continue
                    }
                    map[decoded.id] = DecodedProfileWithMeta(
                        profile = decoded,
                        lookupHmac = entry.row.lookupHmac,
                        fingerprint = entry.fingerprint
                    )
                }
                map
            } finally {
                for (entry in customProfileRows) {
                    entry.zeroize()
                }
            }

            val bindingRows = store.listAllDecryptedWithFingerprints(
                EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS
            )
            try {
                for (entry in bindingRows) {
                    val binding = decodeBindingAndZeroize(entry.row)
                    val presetProfile = builtInPresets[binding.profileId]
                    if (presetProfile != null) {
                        profileSnapshot[binding.targetId] = presetProfile
                        verifiedSnapshot[binding.targetId] = VerifiedCacheEntry(
                            bindingLookupHmac = entry.row.lookupHmac,
                            bindingFingerprint = entry.fingerprint,
                            profile = presetProfile,
                            customProfileLookupHmac = null,
                            customProfileFingerprint = null
                        )
                    } else {
                        val customMeta = customProfilesById[binding.profileId]
                        if (customMeta != null) {
                            profileSnapshot[binding.targetId] = customMeta.profile
                            verifiedSnapshot[binding.targetId] = VerifiedCacheEntry(
                                bindingLookupHmac = entry.row.lookupHmac,
                                bindingFingerprint = entry.fingerprint,
                                profile = customMeta.profile,
                                customProfileLookupHmac = customMeta.lookupHmac,
                                customProfileFingerprint = customMeta.fingerprint
                            )
                        } else {
                            profileSnapshot[binding.targetId] = PermissionProfile.defaultDeny()
                        }
                    }
                }
            } finally {
                for (entry in bindingRows) {
                    entry.zeroize()
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Exception) {
            return
        }
        lastKnownProfileByTarget.putAll(profileSnapshot)
        if (resolutionCacheVersion.get() == version) {
            verifiedMetadataByTarget.putAll(verifiedSnapshot)
            hasWarmedOnce.set(true)
        } else {
            for ((target, profile) in profileSnapshot) {
                lastKnownProfileByTarget.remove(target, profile)
            }
        }
    }

    private suspend fun resolveProfileWithMetaFromStore(targetId: String): VerifiedCacheEntry {
        val bindingHmac = store.computeBlindIndex(DOMAIN_TARGET, targetId)
        val bindingEntry = store.findDecryptedWithFingerprintByBlindIndex(
            tableName = EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS,
            lookupHmac = bindingHmac
        ) ?: return VerifiedCacheEntry(
            bindingLookupHmac = bindingHmac,
            bindingFingerprint = null,
            profile = PermissionProfile.defaultDeny(),
            customProfileLookupHmac = null,
            customProfileFingerprint = null
        )

        val binding = decodeBindingAndZeroize(bindingEntry.row)
        if (binding.targetId != targetId) {
            return VerifiedCacheEntry(
                bindingLookupHmac = bindingHmac,
                bindingFingerprint = bindingEntry.fingerprint,
                profile = PermissionProfile.defaultDeny(),
                customProfileLookupHmac = null,
                customProfileFingerprint = null
            )
        }
        val presetProfile = builtInPresets[binding.profileId]
        if (presetProfile != null) {
            return VerifiedCacheEntry(
                bindingLookupHmac = bindingHmac,
                bindingFingerprint = bindingEntry.fingerprint,
                profile = presetProfile,
                customProfileLookupHmac = null,
                customProfileFingerprint = null
            )
        }
        val customProfile = findCustomProfileWithMetaById(binding.profileId)
        return if (customProfile != null) {
            VerifiedCacheEntry(
                bindingLookupHmac = bindingHmac,
                bindingFingerprint = bindingEntry.fingerprint,
                profile = customProfile.profile,
                customProfileLookupHmac = customProfile.lookupHmac,
                customProfileFingerprint = customProfile.fingerprint
            )
        } else {
            val missingProfileHmac = if (binding.profileId.isNotBlank() && NULL_CHAR !in binding.profileId) {
                store.computeBlindIndex(DOMAIN_PROFILE, binding.profileId)
            } else {
                null
            }
            VerifiedCacheEntry(
                bindingLookupHmac = bindingHmac,
                bindingFingerprint = bindingEntry.fingerprint,
                profile = PermissionProfile.defaultDeny(),
                customProfileLookupHmac = missingProfileHmac,
                customProfileFingerprint = null
            )
        }
    }

    override suspend fun evaluateCapability(
        targetId: String,
        capability: AtomicCapability
    ): ConfirmationLevel {
        return getProfileForTarget(targetId).levelFor(capability)
    }

    override suspend fun listProfiles(): List<PermissionProfile> {
        val bindingsByProfile = loadTargetsGroupedByProfile()
        val customRows = store.listAllDecrypted(EncryptedTableSchema.TABLE_PERMISSION_PROFILES)
        val customProfiles = try {
            val decodedList = ArrayList<PermissionProfile>(customRows.size)
            for (row in customRows) {
                val decoded = decodeProfileAndZeroize(row)
                if (decoded.id in PermissionProfile.IMMUTABLE_PRESET_IDS) {
                    continue
                }
                val assigned = bindingsByProfile[decoded.id].orEmpty()
                decodedList.add(decoded.copy(assignedTargets = assigned))
            }
            decodedList
        } finally {
            for (row in customRows) {
                row.zeroize()
            }
        }
        customProfiles.sortWith(compareBy<PermissionProfile> { it.createdAtEpochSec }.thenBy { it.id })

        val allProfiles = ArrayList<PermissionProfile>(builtInPresets.size + customProfiles.size)
        for ((presetId, presetProfile) in builtInPresets) {
            val assigned = bindingsByProfile[presetId].orEmpty()
            allProfiles.add(presetProfile.copy(assignedTargets = assigned))
        }
        allProfiles.addAll(customProfiles)
        return allProfiles
    }

    override suspend fun saveProfile(profile: PermissionProfile) {
        validateCustomProfileForSave(profile)
        policyMutex.withLock {
            val now = clockEpochSec()
            val persistedProfile = normalizeProfileTimestamps(profile, now)
            val lookupHmac = store.computeBlindIndex(DOMAIN_PROFILE, persistedProfile.id)
            val encoded = encodeProfile(persistedProfile)
            val profileFingerprint = SecureMemory.withZeroizedBytes(encoded) { payload ->
                store.upsertEncryptedByBlindIndexWithFingerprint(
                    tableName = EncryptedTableSchema.TABLE_PERMISSION_PROFILES,
                    lookupHmac = lookupHmac,
                    plaintext = payload,
                    epochSec = persistedProfile.updatedAtEpochSec,
                    schemaVersion = PROFILE_SCHEMA_VERSION
                )
            }
            lastWrittenProfileById[persistedProfile.id] = persistedProfile
            updateCachedEntriesForSavedProfile(
                profile = persistedProfile,
                profileLookupHmac = lookupHmac,
                profileFingerprint = profileFingerprint
            )
            resolutionCacheVersion.incrementAndGet()
        }
    }

    override suspend fun assignTargetToProfile(targetId: String, profileId: String) {
        validateTargetId(targetId)
        validateProfileId(profileId)
        policyMutex.withLock {
            val presetProfile = builtInPresets[profileId]
            val customMeta = if (presetProfile == null) {
                findCustomProfileWithMetaById(profileId)
                    ?: throw IllegalArgumentException("PermissionProfile '$profileId' does not exist")
            } else {
                null
            }
            val targetProfile = presetProfile ?: customMeta!!.profile

            val now = clockEpochSec()
            val binding = TargetBinding(
                targetId = targetId,
                profileId = targetProfile.id,
                updatedAtEpochSec = now
            )
            val bindingHmac = store.computeBlindIndex(DOMAIN_TARGET, targetId)
            val encoded = encodeBinding(binding)
            val bindingFingerprint = SecureMemory.withZeroizedBytes(encoded) { payload ->
                store.upsertEncryptedByBlindIndexWithFingerprint(
                    tableName = EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS,
                    lookupHmac = bindingHmac,
                    plaintext = payload,
                    epochSec = now,
                    schemaVersion = BINDING_SCHEMA_VERSION
                )
            }
            lastWrittenBindingByTarget[targetId] = targetProfile.id
            if (targetProfile.id !in PermissionProfile.IMMUTABLE_PRESET_IDS) {
                lastWrittenProfileById[targetProfile.id] = targetProfile
            }
            lastKnownProfileByTarget[targetId] = targetProfile
            verifiedMetadataByTarget[targetId] = VerifiedCacheEntry(
                bindingLookupHmac = bindingHmac,
                bindingFingerprint = bindingFingerprint,
                profile = targetProfile,
                customProfileLookupHmac = customMeta?.lookupHmac,
                customProfileFingerprint = customMeta?.fingerprint
            )
            resolutionCacheVersion.incrementAndGet()
        }
    }

    override suspend fun applyBulkUpdate(update: BulkPermissionUpdate) {
        if (update.profilesToSave.isEmpty() && update.targetAssignments.isEmpty()) {
            return
        }
        for (profile in update.profilesToSave) {
            validateCustomProfileForSave(profile)
        }
        for ((targetId, profileId) in update.targetAssignments) {
            validateTargetId(targetId)
            validateProfileId(profileId)
        }
        policyMutex.withLock {
            val now = clockEpochSec()
            val dedupedProfiles = LinkedHashMap<String, PermissionProfile>(update.profilesToSave.size)
            for (profile in update.profilesToSave) {
                dedupedProfiles[profile.id] = normalizeProfileTimestamps(profile, now)
            }

            // Resolve any pre-existing custom profiles referenced by targetAssignments that are
            // not being saved in this same batch.
            val existingCustomById = HashMap<String, DecodedProfileWithMeta>()
            for (profileId in update.targetAssignments.values) {
                if (profileId in builtInPresets || profileId in dedupedProfiles || profileId in existingCustomById) {
                    continue
                }
                val found = findCustomProfileWithMetaById(profileId)
                    ?: throw IllegalArgumentException("PermissionProfile '$profileId' does not exist")
                existingCustomById[profileId] = found
            }

            val profileOrder = dedupedProfiles.values.toList()
            val assignmentOrder = update.targetAssignments.entries.toList()
            val profileHmacs = ArrayList<String>(profileOrder.size)
            val assignmentHmacs = ArrayList<String>(assignmentOrder.size)
            val requests = ArrayList<EncryptedUpsertRequest>(profileOrder.size + assignmentOrder.size)

            val fingerprints = try {
                for (profile in profileOrder) {
                    val hmac = store.computeBlindIndex(DOMAIN_PROFILE, profile.id)
                    profileHmacs.add(hmac)
                    requests.add(
                        EncryptedUpsertRequest(
                            tableName = EncryptedTableSchema.TABLE_PERMISSION_PROFILES,
                            lookupHmac = hmac,
                            plaintext = encodeProfile(profile),
                            epochSec = profile.updatedAtEpochSec,
                            schemaVersion = PROFILE_SCHEMA_VERSION
                        )
                    )
                }
                for ((targetId, profileId) in assignmentOrder) {
                    val hmac = store.computeBlindIndex(DOMAIN_TARGET, targetId)
                    assignmentHmacs.add(hmac)
                    requests.add(
                        EncryptedUpsertRequest(
                            tableName = EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS,
                            lookupHmac = hmac,
                            plaintext = encodeBinding(
                                TargetBinding(
                                    targetId = targetId,
                                    profileId = profileId,
                                    updatedAtEpochSec = now
                                )
                            ),
                            epochSec = now,
                            schemaVersion = BINDING_SCHEMA_VERSION
                        )
                    )
                }
                store.upsertEncryptedBatchByBlindIndex(requests)
            } finally {
                for (req in requests) {
                    req.zeroize()
                }
            }

            val savedCustomMetaById = HashMap<String, DecodedProfileWithMeta>(profileOrder.size)
            for (i in profileOrder.indices) {
                val profile = profileOrder[i]
                val profileHmac = profileHmacs[i]
                val profileFp = fingerprints[i]
                savedCustomMetaById[profile.id] = DecodedProfileWithMeta(
                    profile = profile,
                    lookupHmac = profileHmac,
                    fingerprint = profileFp
                )
                lastWrittenProfileById[profile.id] = profile
                updateCachedEntriesForSavedProfile(
                    profile = profile,
                    profileLookupHmac = profileHmac,
                    profileFingerprint = profileFp
                )
            }

            val assignmentOffset = profileOrder.size
            for (i in assignmentOrder.indices) {
                val (targetId, profileId) = assignmentOrder[i]
                val bindingHmac = assignmentHmacs[i]
                val bindingFp = fingerprints[assignmentOffset + i]
                val presetProfile = builtInPresets[profileId]
                val customMeta = if (presetProfile == null) {
                    savedCustomMetaById[profileId] ?: existingCustomById.getValue(profileId)
                } else {
                    null
                }
                val resolvedProfile = presetProfile ?: customMeta!!.profile
                lastWrittenBindingByTarget[targetId] = resolvedProfile.id
                if (resolvedProfile.id !in PermissionProfile.IMMUTABLE_PRESET_IDS) {
                    lastWrittenProfileById[resolvedProfile.id] = resolvedProfile
                }
                lastKnownProfileByTarget[targetId] = resolvedProfile
                verifiedMetadataByTarget[targetId] = VerifiedCacheEntry(
                    bindingLookupHmac = bindingHmac,
                    bindingFingerprint = bindingFp,
                    profile = resolvedProfile,
                    customProfileLookupHmac = customMeta?.lookupHmac,
                    customProfileFingerprint = customMeta?.fingerprint
                )
            }

            resolutionCacheVersion.incrementAndGet()
        }
    }

    override suspend fun deleteProfile(profileId: String) {
        validateProfileId(profileId)
        if (profileId in PermissionProfile.IMMUTABLE_PRESET_IDS) {
            throw SecurityException("Built-in preset profile '$profileId' cannot be deleted")
        }
        policyMutex.withLock {
            val profileHmac = store.computeBlindIndex(DOMAIN_PROFILE, profileId)
            store.deleteByBlindIndex(
                tableName = EncryptedTableSchema.TABLE_PERMISSION_PROFILES,
                lookupHmac = profileHmac
            )
            // Invalidate immediately: a cached binding must never outlive its deleted profile.
            lastWrittenProfileById[profileId] = PermissionProfile.defaultDeny()
            // Bindings to the deleted profile are removed from the database below; mirror that so
            // a later profile re-created under the same id can never inherit them while locked.
            for (entry in lastWrittenBindingByTarget.entries) {
                if (entry.value == profileId) {
                    lastWrittenBindingByTarget.replace(entry.key, profileId, PermissionProfile.DEFAULT_DENY_PROFILE_ID)
                }
            }
            evictCachedEntriesForDeletedProfile(profileId)
            resolutionCacheVersion.incrementAndGet()

            val bindingRows = store.listAllDecrypted(EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS)
            val affectedRowIds = ArrayList<Long>()
            val affectedTargets = ArrayList<String>()
            try {
                for (row in bindingRows) {
                    val binding = decodeBindingAndZeroize(row)
                    if (binding.profileId == profileId) {
                        affectedRowIds.add(row.rowId)
                        affectedTargets.add(binding.targetId)
                    }
                }
            } finally {
                for (row in bindingRows) {
                    row.zeroize()
                }
            }
            try {
                for (rowId in affectedRowIds) {
                    store.deleteByRowId(
                        tableName = EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS,
                        rowId = rowId
                    )
                }
            } finally {
                for (target in affectedTargets) {
                    verifiedMetadataByTarget.remove(target)
                    lastKnownProfileByTarget.remove(target)
                }
                evictCachedEntriesForDeletedProfile(profileId)
                resolutionCacheVersion.incrementAndGet()
            }
        }
    }

    /**
     * Fast Default-Deny check for `NotificationListenerService.onNotificationPosted()` to drop
     * disallowed packages in memory before any text extraction, storage, or logging.
     */
    suspend fun isNotificationReadEnabled(packageName: String): Boolean {
        if (packageName.isBlank() || NULL_CHAR in packageName) return false
        return evaluateCapability(packageName, AtomicCapability.NOTIFICATION_READ).isAllowed
    }

    private suspend fun findCustomProfileWithMetaById(profileId: String): DecodedProfileWithMeta? {
        if (profileId.isBlank() || NULL_CHAR in profileId) return null
        if (profileId in PermissionProfile.IMMUTABLE_PRESET_IDS) return null
        val profileHmac = store.computeBlindIndex(DOMAIN_PROFILE, profileId)
        val entry = store.findDecryptedWithFingerprintByBlindIndex(
            tableName = EncryptedTableSchema.TABLE_PERMISSION_PROFILES,
            lookupHmac = profileHmac
        ) ?: return null
        val decoded = decodeProfileAndZeroize(entry.row)
        return if (decoded.id == profileId && decoded.id !in PermissionProfile.IMMUTABLE_PRESET_IDS) {
            DecodedProfileWithMeta(
                profile = decoded,
                lookupHmac = profileHmac,
                fingerprint = entry.fingerprint
            )
        } else {
            null
        }
    }

    private fun validateCustomProfileForSave(profile: PermissionProfile) {
        if (profile.id in PermissionProfile.IMMUTABLE_PRESET_IDS) {
            throw SecurityException("Built-in preset profile '${profile.id}' is immutable")
        }
        if (profile.preset != PermissionProfilePreset.CUSTOM) {
            throw SecurityException(
                "Custom persisted profile '${profile.id}' must use PermissionProfilePreset.CUSTOM"
            )
        }
        require(NULL_CHAR !in profile.id) { "profile.id must not contain null characters" }
    }

    private fun validateTargetId(targetId: String) {
        require(targetId.isNotBlank() && NULL_CHAR !in targetId) {
            "targetId must be non-blank and must not contain null characters"
        }
    }

    private fun validateProfileId(profileId: String) {
        require(profileId.isNotBlank() && NULL_CHAR !in profileId) {
            "profileId must be non-blank and must not contain null characters"
        }
    }

    private fun normalizeProfileTimestamps(profile: PermissionProfile, now: Long): PermissionProfile {
        return profile.copy(
            createdAtEpochSec = if (profile.createdAtEpochSec > 0L) profile.createdAtEpochSec else now,
            updatedAtEpochSec = if (profile.updatedAtEpochSec > 0L) profile.updatedAtEpochSec else now
        )
    }

    private fun updateCachedEntriesForSavedProfile(
        profile: PermissionProfile,
        profileLookupHmac: String,
        profileFingerprint: RawRowFingerprint
    ) {
        for (entry in verifiedMetadataByTarget.entries) {
            val current = entry.value
            if (current.profile.id == profile.id) {
                verifiedMetadataByTarget[entry.key] = current.copy(
                    profile = profile,
                    customProfileLookupHmac = profileLookupHmac,
                    customProfileFingerprint = profileFingerprint
                )
                lastKnownProfileByTarget[entry.key] = profile
            }
        }
        for (entry in lastKnownProfileByTarget.entries) {
            if (entry.value.id == profile.id) {
                lastKnownProfileByTarget.replace(entry.key, entry.value, profile)
            }
        }
    }

    private fun evictCachedEntriesForDeletedProfile(profileId: String) {
        for (entry in verifiedMetadataByTarget.entries) {
            if (entry.value.profile.id == profileId) {
                verifiedMetadataByTarget.remove(entry.key, entry.value)
                lastKnownProfileByTarget.remove(entry.key)
            }
        }
        for (entry in lastKnownProfileByTarget.entries) {
            if (entry.value.id == profileId) {
                lastKnownProfileByTarget.remove(entry.key, entry.value)
            }
        }
    }

    private suspend fun loadTargetsGroupedByProfile(): Map<String, Set<String>> {
        val rows = store.listAllDecrypted(EncryptedTableSchema.TABLE_PERMISSION_TARGET_BINDINGS)
        return try {
            val grouped = LinkedHashMap<String, MutableSet<String>>()
            for (row in rows) {
                val binding = decodeBindingAndZeroize(row)
                grouped.getOrPut(binding.profileId) { LinkedHashSet() }.add(binding.targetId)
            }
            grouped
        } finally {
            for (row in rows) {
                row.zeroize()
            }
        }
    }

    private fun encodeProfile(profile: PermissionProfile): ByteArray {
        val capabilitiesAsStrings = LinkedHashMap<String, String>(profile.capabilities.size)
        for ((capability, level) in profile.capabilities) {
            capabilitiesAsStrings[capability.name] = level.name
        }
        return StructuredPayloadCodec.encode(formatVersion = PROFILE_SCHEMA_VERSION) {
            writeString(profile.id)
            writeString(profile.name)
            writeString(profile.preset.name)
            writeStringMap(capabilitiesAsStrings)
            writeLong(profile.createdAtEpochSec)
            writeLong(profile.updatedAtEpochSec)
        }
    }

    private fun decodeProfileAndZeroize(row: DecryptedRow): PermissionProfile {
        return try {
            StructuredPayloadCodec.decode(
                bytes = row.plaintext,
                expectedVersion = PROFILE_SCHEMA_VERSION
            ) {
                val id = readString()
                val name = readString()
                val preset = PermissionProfilePreset.valueOf(readString())
                val rawCaps = readStringMap()
                val capabilities = LinkedHashMap<AtomicCapability, ConfirmationLevel>(rawCaps.size)
                for ((capName, levelName) in rawCaps) {
                    capabilities[AtomicCapability.valueOf(capName)] = ConfirmationLevel.valueOf(levelName)
                }
                val createdAt = readLong()
                val updatedAt = readLong()
                PermissionProfile(
                    id = id,
                    name = name,
                    preset = preset,
                    capabilities = capabilities,
                    createdAtEpochSec = createdAt,
                    updatedAtEpochSec = updatedAt
                )
            }
        } finally {
            row.zeroize()
        }
    }

    private fun encodeBinding(binding: TargetBinding): ByteArray {
        return StructuredPayloadCodec.encode(formatVersion = BINDING_SCHEMA_VERSION) {
            writeString(binding.targetId)
            writeString(binding.profileId)
            writeLong(binding.updatedAtEpochSec)
        }
    }

    private fun decodeBindingAndZeroize(row: DecryptedRow): TargetBinding {
        return try {
            StructuredPayloadCodec.decode(
                bytes = row.plaintext,
                expectedVersion = BINDING_SCHEMA_VERSION
            ) {
                TargetBinding(
                    targetId = readString(),
                    profileId = readString(),
                    updatedAtEpochSec = readLong()
                )
            }
        } finally {
            row.zeroize()
        }
    }

    private data class TargetBinding(
        val targetId: String,
        val profileId: String,
        val updatedAtEpochSec: Long
    )

    private data class DecodedProfileWithMeta(
        val profile: PermissionProfile,
        val lookupHmac: String,
        val fingerprint: RawRowFingerprint
    )

    private data class VerifiedCacheEntry(
        val bindingLookupHmac: String,
        val bindingFingerprint: RawRowFingerprint?,
        val profile: PermissionProfile,
        val customProfileLookupHmac: String?,
        val customProfileFingerprint: RawRowFingerprint?
    )

    companion object {
        private const val MAX_CACHE_PUBLISH_ATTEMPTS: Int = 3
        private const val DOMAIN_PROFILE: String = "profile"
        private const val DOMAIN_TARGET: String = "target"
        private const val PROFILE_SCHEMA_VERSION: Int = 1
        private const val BINDING_SCHEMA_VERSION: Int = 1
        private const val NULL_CHAR: Char = '\u0000'
    }
}
