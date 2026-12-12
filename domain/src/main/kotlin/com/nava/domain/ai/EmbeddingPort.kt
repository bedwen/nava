package com.nava.domain.ai

import kotlin.math.sqrt

/**
 * Pure Kotlin document input for batch embedding inference.
 */
data class EmbeddingDocument(
    val title: String,
    val text: String
)

/**
 * Pure Kotlin result of a batch embedding call containing the optional query vector and
 * positionally aligned document vectors (`null` when an entry was blank, failed, or aborted).
 */
data class EmbeddingBatchResult(
    val queryEmbedding: FloatArray?,
    val documentEmbeddings: List<FloatArray?>
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is EmbeddingBatchResult) return false
        if (!nullableFloatArrayEquals(queryEmbedding, other.queryEmbedding)) return false
        if (documentEmbeddings.size != other.documentEmbeddings.size) return false
        for (i in documentEmbeddings.indices) {
            if (!nullableFloatArrayEquals(documentEmbeddings[i], other.documentEmbeddings[i])) {
                return false
            }
        }
        return true
    }

    override fun hashCode(): Int {
        var result = queryEmbedding?.contentHashCode() ?: 0
        for (vec in documentEmbeddings) {
            result = 31 * result + (vec?.contentHashCode() ?: 0)
        }
        return result
    }

    private fun nullableFloatArrayEquals(a: FloatArray?, b: FloatArray?): Boolean {
        if (a === b) return true
        if (a == null || b == null) return false
        return a.contentEquals(b)
    }
}

/**
 * Pure Kotlin port for on-device text embedding inference (e.g., EmbeddingGemma 2 via LiteRT-LM).
 */
interface EmbeddingPort {
    suspend fun isEmbeddingModelAvailable(): Boolean

    suspend fun embedQuery(query: String): FloatArray?

    suspend fun embedDocument(title: String, text: String): FloatArray?

    /**
     * Embeds an optional [query] and zero or more [documents] in a single batch transaction.
     *
     * Default implementation delegates to [isEmbeddingModelAvailable], [embedQuery], and
     * [embedDocument] so existing test fakes remain source-compatible.
     */
    suspend fun embedBatch(
        query: String?,
        documents: List<EmbeddingDocument>
    ): EmbeddingBatchResult {
        if (!isEmbeddingModelAvailable()) {
            return EmbeddingBatchResult(
                queryEmbedding = null,
                documentEmbeddings = List(documents.size) { null }
            )
        }
        val queryVec = if (query != null) {
            embedQuery(query) ?: return EmbeddingBatchResult(
                queryEmbedding = null,
                documentEmbeddings = List(documents.size) { null }
            )
        } else {
            null
        }
        val docVecs = documents.map { doc -> embedDocument(doc.title, doc.text) }
        return EmbeddingBatchResult(
            queryEmbedding = queryVec,
            documentEmbeddings = docVecs
        )
    }

    suspend fun unloadEmbeddingModel()

    companion object {
        /**
         * Computes cosine similarity between [a] and [b] using a pure primitive loop with zero
         * heap boxing. Returns `0f` on empty vectors, length mismatch, zero norm, or non-finite values.
         */
        fun cosineSimilarity(a: FloatArray, b: FloatArray): Float {
            if (a.isEmpty() || a.size != b.size) return 0f
            var dot = 0.0
            var normA = 0.0
            var normB = 0.0
            var i = 0
            val len = a.size
            while (i < len) {
                val va = a[i].toDouble()
                val vb = b[i].toDouble()
                dot += va * vb
                normA += va * va
                normB += vb * vb
                i++
            }
            if (normA <= 0.0 || normB <= 0.0) return 0f
            val denom = sqrt(normA) * sqrt(normB)
            if (denom <= 0.0 || !dot.isFinite() || !denom.isFinite()) return 0f
            val sim = (dot / denom).toFloat()
            return if (sim.isFinite()) sim.coerceIn(-1f, 1f) else 0f
        }
    }
}
