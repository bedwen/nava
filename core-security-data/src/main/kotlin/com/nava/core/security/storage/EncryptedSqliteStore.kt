package com.nava.core.security.storage

import com.nava.core.security.crypto.AesGcmCryptoEngine
import com.nava.core.security.crypto.AndroidKeystoreKeyProvider
import com.nava.core.security.crypto.CryptoKeyProvider
import com.nava.core.security.crypto.HmacSha256Engine
import com.nava.core.security.crypto.KeyAliases
import com.nava.core.security.crypto.KeyUnavailability
import com.nava.core.security.crypto.SecureMemory
import java.security.MessageDigest
import java.util.concurrent.locks.ReentrantReadWriteLock
import javax.crypto.SecretKey
import kotlin.concurrent.read
import kotlin.concurrent.write
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Unauthenticated raw row identity and SHA-256 ciphertext digest used to verify in-memory cache
 * entries against on-disk storage without invoking Android Keystore or AES-GCM decryption.
 */
data class RawRowFingerprint(
    val rowId: Long,
    val payloadSha256: ByteArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RawRowFingerprint) return false
        return rowId == other.rowId && MessageDigest.isEqual(payloadSha256, other.payloadSha256)
    }

    override fun hashCode(): Int {
        var result = rowId.hashCode()
        result = 31 * result + payloadSha256.contentHashCode()
        return result
    }
}

/**
 * Pair of a [DecryptedRow] and the [RawRowFingerprint] of the underlying ciphertext row.
 */
data class DecryptedRowWithFingerprint(
    val row: DecryptedRow,
    val fingerprint: RawRowFingerprint
) {
    fun zeroize() {
        row.zeroize()
    }
}

/**
 * Single encrypted row upsert request for [EncryptedSqliteStore.upsertEncryptedBatchByBlindIndex].
 */
data class EncryptedUpsertRequest(
    val tableName: String,
    val lookupHmac: String,
    val plaintext: ByteArray,
    val epochSec: Long,
    val schemaVersion: Int = 1
) {
    fun zeroize() {
        SecureMemory.zeroize(plaintext)
    }
}

/**
 * Thread-safe encrypted SQLite store providing column-level `AES-256-GCM` encryption with
 * row-bound Associated Authenticated Data (`AAD = "$tableName:$rowId:$columnName"`) and
 * deterministic `HMAC-SHA256` blind indexing.
 */
class EncryptedSqliteStore(
    private val storage: EncryptedRowStorage,
    private val keyProvider: CryptoKeyProvider,
    private val aesGcmEngine: AesGcmCryptoEngine = AesGcmCryptoEngine(),
    private val hmacEngine: HmacSha256Engine = HmacSha256Engine(),
    private val dispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val writeMutex = Mutex()
    private val lifecycleLock = ReentrantReadWriteLock()

    /**
     * Computes a deterministic `HMAC-SHA256` blind index over `\u0000`-separated [segments]
     * using `nava_blind_index_key` (PLAN.md Section 3.1 `languageCode + "\u0000" + canonicalSkeleton`).
     */
    fun computeBlindIndex(vararg segments: String): String {
        val key = keyProvider.getOrCreateBlindIndexKey()
        return try {
            hmacEngine.computeBlindIndex(key, *segments)
        } catch (e: Throwable) {
            if (KeyUnavailability.isPermanentKeyLoss(e)) {
                invalidateKeyHandleIfSupported(KeyAliases.BLIND_INDEX_KEY)
            }
            throw e
        }
    }

    /**
     * Computes a null-byte-safe, domain-collision-free `HMAC-SHA256` blind index over
     * length-prefixed [segments] encoded via [StructuredPayloadCodec].
     */
    fun computeStructuredBlindIndex(vararg segments: String): String {
        require(segments.isNotEmpty()) { "Structured blind index requires at least one segment" }
        val encoded = StructuredPayloadCodec.encode {
            writeStringList(segments.toList())
        }
        return SecureMemory.withZeroizedBytes(encoded) { payload ->
            val key = keyProvider.getOrCreateBlindIndexKey()
            try {
                hmacEngine.computeHmacHex(key, payload)
            } catch (e: Throwable) {
                if (KeyUnavailability.isPermanentKeyLoss(e)) {
                    invalidateKeyHandleIfSupported(KeyAliases.BLIND_INDEX_KEY)
                }
                throw e
            }
        }
    }

    /**
     * Encrypts [plaintext] with `nava_db_master_key` and row-bound AAD
     * (`"$tableName:$rowId:$columnName"`).
     */
    fun encryptColumn(
        tableName: String,
        rowId: Long,
        columnName: String,
        plaintext: ByteArray
    ): ByteArray {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        val aad = aesGcmEngine.buildRowAad(validTable, rowId, columnName)
        val masterKey = keyProvider.getOrCreateDbMasterKey()
        return try {
            aesGcmEngine.encrypt(masterKey, plaintext, aad)
        } catch (e: Throwable) {
            if (KeyUnavailability.isPermanentKeyLoss(e)) {
                invalidateKeyHandleIfSupported(KeyAliases.DB_MASTER_KEY)
            }
            throw e
        }
    }

    /**
     * Decrypts [blob] with `nava_db_master_key` verifying row-bound AAD
     * (`"$tableName:$rowId:$columnName"`).
     *
     * Propagates `AEADBadTagException` if ciphertext was tampered with or swapped across rows,
     * columns, or tables.
     */
    fun decryptColumn(
        tableName: String,
        rowId: Long,
        columnName: String,
        blob: ByteArray
    ): ByteArray {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        val masterKey = keyProvider.getOrCreateDbMasterKey()
        return decryptColumnWithKey(validTable, rowId, columnName, blob, masterKey)
    }

    /**
     * Allocates a fresh row ID, encrypts [plaintext] bound to that row ID, and inserts the row.
     */
    suspend fun insertEncrypted(
        tableName: String,
        lookupHmac: String,
        plaintext: ByteArray,
        epochSec: Long,
        schemaVersion: Int = 1
    ): Long = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        require(lookupHmac.isNotBlank()) { "lookupHmac must not be blank" }
        require(schemaVersion > 0) { "schemaVersion must be positive" }
        writeMutex.withLock {
            lifecycleLock.read {
                storage.withTransaction {
                    val rowId = storage.allocateRowId(validTable)
                    val encryptedBlob = encryptColumn(
                        tableName = validTable,
                        rowId = rowId,
                        columnName = EncryptedTableSchema.COL_PAYLOAD_BLOB,
                        plaintext = plaintext
                    )
                    storage.insertRow(
                        validTable,
                        RawEncryptedRow(
                            rowId = rowId,
                            lookupHmac = lookupHmac,
                            schemaVersion = schemaVersion,
                            createdEpochSec = epochSec,
                            updatedEpochSec = epochSec,
                            payloadBlob = encryptedBlob
                        )
                    )
                    rowId
                }
            }
        }
    }

    /**
     * Atomically updates an existing row matching [lookupHmac] (reusing its `rowId` and
     * `createdEpochSec` while re-encrypting with a fresh IV) or inserts a newly allocated row.
     */
    suspend fun upsertEncryptedByBlindIndex(
        tableName: String,
        lookupHmac: String,
        plaintext: ByteArray,
        epochSec: Long,
        schemaVersion: Int = 1
    ): Long = upsertEncryptedByBlindIndexWithFingerprint(
        tableName = tableName,
        lookupHmac = lookupHmac,
        plaintext = plaintext,
        epochSec = epochSec,
        schemaVersion = schemaVersion
    ).rowId

    /**
     * Same as [upsertEncryptedByBlindIndex], returning the resulting [RawRowFingerprint] so
     * write-through caches can record the committed `rowId` and ciphertext SHA-256 digest without
     * a second storage lookup.
     */
    suspend fun upsertEncryptedByBlindIndexWithFingerprint(
        tableName: String,
        lookupHmac: String,
        plaintext: ByteArray,
        epochSec: Long,
        schemaVersion: Int = 1
    ): RawRowFingerprint = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        require(lookupHmac.isNotBlank()) { "lookupHmac must not be blank" }
        require(schemaVersion > 0) { "schemaVersion must be positive" }
        writeMutex.withLock {
            lifecycleLock.read {
                storage.withTransaction {
                    val existing = storage.findByLookupHmac(validTable, lookupHmac)
                    val rowId = existing?.rowId ?: storage.allocateRowId(validTable)
                    val createdEpochSec = existing?.createdEpochSec ?: epochSec
                    val encryptedBlob = encryptColumn(
                        tableName = validTable,
                        rowId = rowId,
                        columnName = EncryptedTableSchema.COL_PAYLOAD_BLOB,
                        plaintext = plaintext
                    )
                    storage.upsertByLookupHmac(
                        validTable,
                        RawEncryptedRow(
                            rowId = rowId,
                            lookupHmac = lookupHmac,
                            schemaVersion = schemaVersion,
                            createdEpochSec = createdEpochSec,
                            updatedEpochSec = epochSec,
                            payloadBlob = encryptedBlob
                        )
                    )
                    RawRowFingerprint(
                        rowId = rowId,
                        payloadSha256 = sha256(encryptedBlob)
                    )
                }
            }
        }
    }

    /**
     * Atomically upserts all [requests] inside a single [EncryptedRowStorage.withTransaction]
     * call under [writeMutex], acquiring `nava_db_master_key` once for the entire batch and
     * returning the resulting [RawRowFingerprint] list in request order.
     */
    suspend fun upsertEncryptedBatchByBlindIndex(
        requests: List<EncryptedUpsertRequest>
    ): List<RawRowFingerprint> = withContext(dispatcher) {
        if (requests.isEmpty()) return@withContext emptyList()
        val validated = ArrayList<Pair<String, EncryptedUpsertRequest>>(requests.size)
        for (req in requests) {
            val validTable = EncryptedTableSchema.validateTableName(req.tableName)
            require(req.lookupHmac.isNotBlank()) { "lookupHmac must not be blank" }
            require(req.schemaVersion > 0) { "schemaVersion must be positive" }
            validated.add(validTable to req)
        }
        writeMutex.withLock {
            val masterKey = keyProvider.getOrCreateDbMasterKey()
            lifecycleLock.read {
                storage.withTransaction {
                    val fingerprints = ArrayList<RawRowFingerprint>(validated.size)
                    for ((validTable, req) in validated) {
                        val existing = storage.findByLookupHmac(validTable, req.lookupHmac)
                        val rowId = existing?.rowId ?: storage.allocateRowId(validTable)
                        val createdEpochSec = existing?.createdEpochSec ?: req.epochSec
                        val aad = aesGcmEngine.buildRowAad(
                            tableName = validTable,
                            rowId = rowId,
                            columnName = EncryptedTableSchema.COL_PAYLOAD_BLOB
                        )
                        val encryptedBlob = try {
                            aesGcmEngine.encrypt(masterKey, req.plaintext, aad)
                        } catch (e: Throwable) {
                            if (KeyUnavailability.isPermanentKeyLoss(e)) {
                                invalidateKeyHandleIfSupported(KeyAliases.DB_MASTER_KEY)
                            }
                            throw e
                        }
                        storage.upsertByLookupHmac(
                            validTable,
                            RawEncryptedRow(
                                rowId = rowId,
                                lookupHmac = req.lookupHmac,
                                schemaVersion = req.schemaVersion,
                                createdEpochSec = createdEpochSec,
                                updatedEpochSec = req.epochSec,
                                payloadBlob = encryptedBlob
                            )
                        )
                        fingerprints.add(
                            RawRowFingerprint(
                                rowId = rowId,
                                payloadSha256 = sha256(encryptedBlob)
                            )
                        )
                    }
                    fingerprints
                }
            }
        }
    }

    /**
     * Returns the raw [RawRowFingerprint] (`rowId` + SHA-256 of `payloadBlob`) for the row
     * matching [lookupHmac] in [tableName], or null if absent. Never invokes [CryptoKeyProvider]
     * or [AesGcmCryptoEngine].
     */
    suspend fun findRawRowFingerprintByBlindIndex(
        tableName: String,
        lookupHmac: String
    ): RawRowFingerprint? = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        require(lookupHmac.isNotBlank()) { "lookupHmac must not be blank" }
        val raw = lifecycleLock.read {
            storage.findByLookupHmac(validTable, lookupHmac)
        } ?: return@withContext null
        RawRowFingerprint(
            rowId = raw.rowId,
            payloadSha256 = sha256(raw.payloadBlob)
        )
    }

    /** Looks up and decrypts the row matching [lookupHmac] in [tableName], or returns null. */
    suspend fun findDecryptedByBlindIndex(
        tableName: String,
        lookupHmac: String
    ): DecryptedRow? = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        require(lookupHmac.isNotBlank()) { "lookupHmac must not be blank" }
        val raw = lifecycleLock.read {
            storage.findByLookupHmac(validTable, lookupHmac)
        } ?: return@withContext null
        decryptRow(validTable, raw)
    }

    /**
     * Looks up and decrypts the row matching [lookupHmac] in [tableName], returning both the
     * [DecryptedRow] and its [RawRowFingerprint], or null if absent.
     */
    suspend fun findDecryptedWithFingerprintByBlindIndex(
        tableName: String,
        lookupHmac: String
    ): DecryptedRowWithFingerprint? = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        require(lookupHmac.isNotBlank()) { "lookupHmac must not be blank" }
        val raw = lifecycleLock.read {
            storage.findByLookupHmac(validTable, lookupHmac)
        } ?: return@withContext null
        DecryptedRowWithFingerprint(
            row = decryptRow(validTable, raw),
            fingerprint = RawRowFingerprint(
                rowId = raw.rowId,
                payloadSha256 = sha256(raw.payloadBlob)
            )
        )
    }

    /** Looks up and decrypts the row matching [rowId] in [tableName], or returns null. */
    suspend fun findDecryptedByRowId(
        tableName: String,
        rowId: Long
    ): DecryptedRow? = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        require(rowId > 0L) { "rowId must be positive" }
        val raw = lifecycleLock.read {
            storage.findByRowId(validTable, rowId)
        } ?: return@withContext null
        decryptRow(validTable, raw)
    }

    /** Lists and decrypts all rows in [tableName]. */
    suspend fun listAllDecrypted(tableName: String): List<DecryptedRow> = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        val rawRows = lifecycleLock.read {
            storage.listRows(validTable)
        }
        decryptRowsOrZeroize(validTable, rawRows)
    }

    /**
     * Lists and decrypts all rows in [tableName] along with each row's [RawRowFingerprint],
     * zeroizing all already-decrypted rows if any row fails authentication.
     */
    suspend fun listAllDecryptedWithFingerprints(
        tableName: String
    ): List<DecryptedRowWithFingerprint> = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        val rawRows = lifecycleLock.read {
            storage.listRows(validTable)
        }
        if (rawRows.isEmpty()) return@withContext emptyList()
        val masterKey = keyProvider.getOrCreateDbMasterKey()
        val result = ArrayList<DecryptedRowWithFingerprint>(rawRows.size)
        try {
            for (raw in rawRows) {
                result.add(
                    DecryptedRowWithFingerprint(
                        row = decryptRowWithKey(validTable, raw, masterKey),
                        fingerprint = RawRowFingerprint(
                            rowId = raw.rowId,
                            payloadSha256 = sha256(raw.payloadBlob)
                        )
                    )
                )
            }
            result
        } catch (e: Throwable) {
            for (entry in result) {
                entry.zeroize()
            }
            throw e
        }
    }

    /**
     * Lists and decrypts all rows in [tableName], skipping rows whose ciphertext fails integrity
     * checks (tampered or corrupted) so maintenance passes are not blocked by a single bad row.
     * Key-level failures (device locked, permanent key loss) still propagate.
     */
    suspend fun listAllDecryptedSkippingCorrupt(tableName: String): List<DecryptedRow> =
        withContext(dispatcher) {
            val validTable = EncryptedTableSchema.validateTableName(tableName)
            val rawRows = lifecycleLock.read {
                storage.listRows(validTable)
            }
            if (rawRows.isEmpty()) return@withContext emptyList()
            val masterKey = keyProvider.getOrCreateDbMasterKey()
            val result = ArrayList<DecryptedRow>(rawRows.size)
            try {
                for (raw in rawRows) {
                    try {
                        result.add(decryptRowWithKey(validTable, raw, masterKey))
                    } catch (ce: kotlinx.coroutines.CancellationException) {
                        throw ce
                    } catch (e: Exception) {
                        if (KeyUnavailability.isTransient(e) || KeyUnavailability.isPermanentKeyLoss(e)) {
                            throw e
                        }
                        // Tampered, truncated, or otherwise corrupted row: skipped.
                    }
                }
                result
            } catch (e: Throwable) {
                for (decrypted in result) decrypted.zeroize()
                throw e
            }
        }

    /** Lists and decrypts up to [limit] most recently updated rows in [tableName]. */
    suspend fun listRecentDecrypted(
        tableName: String,
        limit: Int
    ): List<DecryptedRow> = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        if (limit <= 0) return@withContext emptyList()
        val rawRows = lifecycleLock.read {
            storage.listRecent(validTable, limit)
        }
        decryptRowsOrZeroize(validTable, rawRows)
    }

    /**
     * Lists and decrypts up to [limit] most recently updated rows matching [lookupHmac]
     * in [tableName], zeroizing already-decrypted rows if any row fails authentication.
     */
    suspend fun listRecentDecryptedByBlindIndex(
        tableName: String,
        lookupHmac: String,
        limit: Int
    ): List<DecryptedRow> = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        require(lookupHmac.isNotBlank()) { "lookupHmac must not be blank" }
        if (limit <= 0) return@withContext emptyList()
        val rawRows = lifecycleLock.read {
            storage.listRecentByLookupHmac(validTable, lookupHmac, limit)
        }
        decryptRowsOrZeroize(validTable, rawRows)
    }

    /** Deletes rows matching [lookupHmac] in [tableName]. */
    suspend fun deleteByBlindIndex(
        tableName: String,
        lookupHmac: String
    ): Boolean = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        require(lookupHmac.isNotBlank()) { "lookupHmac must not be blank" }
        writeMutex.withLock {
            lifecycleLock.read {
                storage.deleteByLookupHmac(validTable, lookupHmac)
            }
        }
    }

    /** Deletes the row matching [rowId] in [tableName]. */
    suspend fun deleteByRowId(
        tableName: String,
        rowId: Long
    ): Boolean = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        require(rowId > 0L) { "rowId must be positive" }
        writeMutex.withLock {
            lifecycleLock.read {
                storage.deleteByRowId(validTable, rowId)
            }
        }
    }

    /** Evicts least-recently-updated rows beyond [maxEntries] from [tableName]. */
    suspend fun evictLru(
        tableName: String,
        maxEntries: Int
    ): Int = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        writeMutex.withLock {
            lifecycleLock.read {
                storage.deleteOlderThanMaxCount(validTable, maxEntries)
            }
        }
    }

    /** Updates `updated_epoch_sec` for LRU tracking without re-encrypting `payload_blob`. */
    suspend fun touchUpdatedEpochSec(
        tableName: String,
        rowId: Long,
        updatedEpochSec: Long
    ): Boolean = withContext(dispatcher) {
        val validTable = EncryptedTableSchema.validateTableName(tableName)
        require(rowId > 0L) { "rowId must be positive" }
        writeMutex.withLock {
            lifecycleLock.read {
                storage.touchUpdatedEpochSec(validTable, rowId, updatedEpochSec)
            }
        }
    }

    /** Closes the underlying storage backend. */
    suspend fun close() = withContext(dispatcher) {
        writeMutex.withLock {
            lifecycleLock.write {
                storage.close()
            }
        }
    }

    private fun decryptRowsOrZeroize(
        validTable: String,
        rawRows: List<RawEncryptedRow>
    ): List<DecryptedRow> {
        if (rawRows.isEmpty()) return emptyList()
        val masterKey = keyProvider.getOrCreateDbMasterKey()
        val result = ArrayList<DecryptedRow>(rawRows.size)
        try {
            for (raw in rawRows) {
                result.add(decryptRowWithKey(validTable, raw, masterKey))
            }
            return result
        } catch (e: Throwable) {
            for (decrypted in result) {
                decrypted.zeroize()
            }
            throw e
        }
    }

    private fun sha256(bytes: ByteArray): ByteArray {
        return MessageDigest.getInstance("SHA-256").digest(bytes)
    }

    private fun decryptRow(validTable: String, raw: RawEncryptedRow): DecryptedRow {
        val masterKey = keyProvider.getOrCreateDbMasterKey()
        return decryptRowWithKey(validTable, raw, masterKey)
    }

    private fun decryptRowWithKey(
        validTable: String,
        raw: RawEncryptedRow,
        masterKey: SecretKey
    ): DecryptedRow {
        val plaintext = decryptColumnWithKey(
            validTable = validTable,
            rowId = raw.rowId,
            columnName = EncryptedTableSchema.COL_PAYLOAD_BLOB,
            blob = raw.payloadBlob,
            masterKey = masterKey
        )
        return DecryptedRow(
            rowId = raw.rowId,
            lookupHmac = raw.lookupHmac,
            schemaVersion = raw.schemaVersion,
            createdEpochSec = raw.createdEpochSec,
            updatedEpochSec = raw.updatedEpochSec,
            plaintext = plaintext
        )
    }

    private fun decryptColumnWithKey(
        validTable: String,
        rowId: Long,
        columnName: String,
        blob: ByteArray,
        masterKey: SecretKey
    ): ByteArray {
        val aad = aesGcmEngine.buildRowAad(validTable, rowId, columnName)
        return try {
            aesGcmEngine.decrypt(masterKey, blob, aad)
        } catch (e: Throwable) {
            if (KeyUnavailability.isPermanentKeyLoss(e)) {
                invalidateKeyHandleIfSupported(KeyAliases.DB_MASTER_KEY)
            }
            throw e
        }
    }

    private fun invalidateKeyHandleIfSupported(alias: String) {
        (keyProvider as? AndroidKeystoreKeyProvider)?.invalidateCachedKey(alias)
    }
}
