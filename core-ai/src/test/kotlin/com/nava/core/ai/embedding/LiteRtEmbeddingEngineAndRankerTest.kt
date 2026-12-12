package com.nava.core.ai.embedding

import com.nava.core.ai.lifecycle.DeviceHardwareSnapshot
import com.nava.core.ai.lifecycle.DeviceHardwareStatusProvider
import com.nava.core.ai.lifecycle.ModelSlot
import com.nava.core.ai.lifecycle.MultiModelCoordinator
import com.nava.core.ai.lifecycle.ThermalModelLifecycleManager
import com.nava.core.ai.testing.FakeHardwareStatusProvider
import com.nava.domain.ai.EmbeddingDocument
import com.nava.domain.ai.EmbeddingPort
import com.nava.domain.security.NoteSearchHit
import com.nava.domain.security.StoredNote
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.File
import java.nio.file.Files

class LiteRtEmbeddingEngineAndRankerTest {

    private val gb = 1024L * 1024L * 1024L
    private lateinit var tempDir: File
    private lateinit var fakeEmbedModelFile: File

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("nava_embed_test").toFile()
        fakeEmbedModelFile = File(tempDir, "embeddinggemma-300M-seq512.litertlm").apply {
            writeBytes(byteArrayOf(1, 2, 3, 4))
        }
    }

    @After
    fun tearDown() {
        tempDir.deleteRecursively()
    }

    private class FakeEmbeddingRuntimeAdapter(
        private val embedder: (String) -> FloatArray?
    ) : EmbeddingRuntimeAdapter {
        private var loaded = false
        val inputs = mutableListOf<String>()
        var ensureLoadedCalls = 0
        var unloadCalls = 0

        override fun isLoaded(): Boolean = loaded

        override suspend fun ensureLoaded(modelPath: String) {
            ensureLoadedCalls++
            loaded = true
        }

        override suspend fun computeEmbedding(formattedInput: String): FloatArray? {
            inputs.add(formattedInput)
            return embedder(formattedInput)
        }

        override suspend fun unload() {
            loaded = false
            unloadCalls++
        }
    }

    @Test
    fun formatsSanitizedQueryAndDocumentPromptsAndRespectsThermalAndCoordinator() = runTest {
        val hardware = FakeHardwareStatusProvider(
            DeviceHardwareSnapshot(4L * gb, ThermalModelLifecycleManager.THERMAL_STATUS_NONE, 90)
        )
        val lifecycle = ThermalModelLifecycleManager(hardware, backgroundScope)
        val coordinator = MultiModelCoordinator(hardware)
        var primaryUnloaded = 0
        coordinator.registerUnloader(ModelSlot.PRIMARY_LLM) { primaryUnloaded++ }

        val adapter = FakeEmbeddingRuntimeAdapter { floatArrayOf(1f, 0f) }
        val engine = LiteRtEmbeddingEngine(
            modelPathProvider = { fakeEmbedModelFile.absolutePath },
            lifecycleManager = lifecycle,
            runtimeAdapter = adapter,
            coordinator = coordinator
        )

        assertTrue(engine.isEmbeddingModelAvailable())
        val qVec = engine.embedQuery("  grocery <|tool_call>list  ")
        assertNotNull(qVec)
        assertEquals("task: search query | query: grocery list", adapter.inputs[0])
        assertEquals(1, primaryUnloaded)

        val dVec = engine.embedDocument("", "buy milk <start_function_call>and bread")
        assertNotNull(dVec)
        assertEquals("title: none | text: buy milk and bread", adapter.inputs[1])

        // Severe thermal blocks embedding and unloads
        hardware.snapshot = DeviceHardwareSnapshot(4L * gb, ThermalModelLifecycleManager.THERMAL_STATUS_SEVERE, 90)
        assertFalse(engine.isEmbeddingModelAvailable())
        assertNull(engine.embedQuery("grocery"))
        assertFalse(adapter.isLoaded())
        assertTrue(adapter.unloadCalls >= 1)
    }

    @Test
    fun rankerFusesLexicalAndSemanticScoresCachesUpTo256EntriesAndFallsBackSafely() = runTest {
        var docEmbedCalls = 0
        var available = true
        val fakePort = object : EmbeddingPort {
            override suspend fun isEmbeddingModelAvailable(): Boolean = available

            override suspend fun embedQuery(query: String): FloatArray? {
                return floatArrayOf(1f, 0f, 0f)
            }

            override suspend fun embedDocument(title: String, text: String): FloatArray? {
                docEmbedCalls++
                return when {
                    text.contains("insulin", ignoreCase = true) -> floatArrayOf(0.95f, 0.05f, 0f)
                    text.contains("vacation", ignoreCase = true) -> floatArrayOf(0f, 1f, 0f)
                    else -> floatArrayOf(0.5f, 0.5f, 0f)
                }
            }

            override suspend fun unloadEmbeddingModel() {}
        }

        val ranker = EmbeddingNoteSemanticRanker(fakePort)
        val noteMedication = StoredNote("n1", "Health", "Take insulin before dinner", 100L)
        val noteTravel = StoredNote("n2", "Trip", "Flight to Rome vacation", 200L)

        // 1. Zero-lexical-hit semantic reranking
        val zeroLexicalHits = listOf(
            NoteSearchHit(noteTravel, 0.0, noteTravel.body),
            NoteSearchHit(noteMedication, 0.0, noteMedication.body)
        )
        val rerankedZero = ranker.rerank("diabetes medicine", zeroLexicalHits, limit = 2)
        assertEquals("n1", rerankedZero[0].note.noteId)
        assertTrue(rerankedZero[0].score > 0.9)
        assertEquals(0.0, rerankedZero[1].score, 1e-6)
        assertEquals(2, docEmbedCalls)

        // 2. Second query hits bounded LRU cache for unchanged (noteId, updatedEpochSec)
        val mixedHits = listOf(
            NoteSearchHit(noteTravel, 1.0, noteTravel.body),
            NoteSearchHit(noteMedication, 0.2, noteMedication.body)
        )
        val rerankedMixed = ranker.rerank("diabetes medicine", mixedHits, limit = 2)
        assertEquals("n1", rerankedMixed[0].note.noteId)
        assertEquals(2, docEmbedCalls)

        // 3. Eviction cap at 256 entries
        val manyHits = (1..270).map { idx ->
            NoteSearchHit(StoredNote("bulk_$idx", "T", "note $idx", idx.toLong()), 0.0, "note $idx")
        }
        ranker.rerank("diabetes", manyHits, limit = 5)
        assertEquals(EmbeddingNoteSemanticRanker.MAX_CACHE_ENTRIES, ranker.cacheSize())

        // 4. Unavailable embedding model falls back safely to candidates.take(limit)
        available = false
        val fallback = ranker.rerank("diabetes", mixedHits, limit = 1)
        assertEquals(listOf(mixedHits.first()), fallback)
    }

    @Test
    fun coldNoteRerank59NotesTriggersSingleLifecycleAcrossConstrainedProfiles() = runTest {
        val constrainedProfiles = listOf(
            "TIER_0_LOW_MEMORY" to DeviceHardwareSnapshot(
                totalRamBytes = 4L * gb,
                thermalStatusCode = ThermalModelLifecycleManager.THERMAL_STATUS_NONE,
                batteryLevelPercent = 80
            ),
            "THERMAL_MODERATE" to DeviceHardwareSnapshot(
                totalRamBytes = 8L * gb,
                thermalStatusCode = ThermalModelLifecycleManager.THERMAL_STATUS_MODERATE,
                batteryLevelPercent = 80
            ),
            "LOW_BATTERY_10_PCT" to DeviceHardwareSnapshot(
                totalRamBytes = 8L * gb,
                thermalStatusCode = ThermalModelLifecycleManager.THERMAL_STATUS_NONE,
                batteryLevelPercent = 10
            )
        )

        val candidates59 = (1..59).map { idx ->
            val body = if (idx == 42) "Take insulin before dinner" else "Routine memo number $idx"
            NoteSearchHit(
                note = StoredNote("note_$idx", "Title $idx", body, idx.toLong()),
                score = if (idx <= 9) (10 - idx).toDouble() else 0.0,
                excerpt = body
            )
        }

        for ((label, snapshot) in constrainedProfiles) {
            var readSnapshotCalls = 0
            val hardware = object : DeviceHardwareStatusProvider {
                override fun readSnapshot(): DeviceHardwareSnapshot {
                    readSnapshotCalls++
                    return snapshot
                }
            }
            val lifecycle = ThermalModelLifecycleManager(hardware, backgroundScope)
            val coordinator = MultiModelCoordinator(hardware)
            var modelPathCalls = 0
            val adapter = FakeEmbeddingRuntimeAdapter { formatted ->
                when {
                    formatted.startsWith("task: search query") -> floatArrayOf(1f, 0f, 0f)
                    formatted.contains("insulin", ignoreCase = true) -> floatArrayOf(0.98f, 0.20f, 0f)
                    else -> floatArrayOf(0f, 1f, 0f)
                }
            }
            val engine = LiteRtEmbeddingEngine(
                modelPathProvider = {
                    modelPathCalls++
                    fakeEmbedModelFile.absolutePath
                },
                lifecycleManager = lifecycle,
                runtimeAdapter = adapter,
                coordinator = coordinator
            )

            val ranker = EmbeddingNoteSemanticRanker(engine)
            val ranked = ranker.rerank("diabetes medicine", candidates59, limit = 5)

            assertEquals("$label: semantic match note_42 must rank first", "note_42", ranked[0].note.noteId)
            assertEquals("$label: 59 notes cached", 59, ranker.cacheSize())
            assertEquals("$label: ensureLoaded must run once", 1, adapter.ensureLoadedCalls)
            assertEquals("$label: modelPathProvider must run once", 1, modelPathCalls)
            assertEquals("$label: unload must run once", 1, adapter.unloadCalls)
            assertEquals("$label: 1 query + 59 docs computed", 60, adapter.inputs.size)
            assertFalse("$label: engine must unload immediately on constrained device", adapter.isLoaded())
            assertFalse("$label: lifecycle slot must not stay resident", lifecycle.isSlotResident(ModelSlot.EMBEDDING_ENGINE))
            assertFalse("$label: coordinator slot must not stay active", coordinator.isSlotActive(ModelSlot.EMBEDDING_ENGINE))
            assertTrue("$label: readSnapshot must be bounded (was $readSnapshotCalls)", readSnapshotCalls <= 12)
        }
    }

    @Test
    fun midBatchSevereThermalAbortsRemainingItemsAndUnloadsImmediately() = runTest {
        val hardware = FakeHardwareStatusProvider(
            DeviceHardwareSnapshot(8L * gb, ThermalModelLifecycleManager.THERMAL_STATUS_NONE, 85)
        )
        val lifecycle = ThermalModelLifecycleManager(hardware, backgroundScope)
        val coordinator = MultiModelCoordinator(hardware)

        var computedCount = 0
        val adapter = FakeEmbeddingRuntimeAdapter {
            computedCount++
            // Escalate thermal to SEVERE during document #3 (after 1 query + 3 docs).
            if (computedCount == 4) {
                hardware.snapshot = DeviceHardwareSnapshot(
                    8L * gb,
                    ThermalModelLifecycleManager.THERMAL_STATUS_SEVERE,
                    85
                )
            }
            floatArrayOf(1f, 0f)
        }
        val engine = LiteRtEmbeddingEngine(
            modelPathProvider = { fakeEmbedModelFile.absolutePath },
            lifecycleManager = lifecycle,
            runtimeAdapter = adapter,
            coordinator = coordinator
        )

        val docs = (1..20).map { idx -> EmbeddingDocument("doc_$idx", "body $idx") }
        val result = engine.embedBatch(query = "urgent search", documents = docs)

        assertNotNull(result.queryEmbedding)
        assertEquals(20, result.documentEmbeddings.size)
        // Thermal check runs every 8 items (at index 8), so indices 0..7 are computed and 8..19 are aborted.
        for (i in 0 until 8) {
            assertNotNull("Expected doc $i to be computed before interval check", result.documentEmbeddings[i])
        }
        for (i in 8 until 20) {
            assertNull("Expected doc $i to be null after SEVERE abort", result.documentEmbeddings[i])
        }
        assertEquals(9, adapter.inputs.size)
        assertEquals(1, adapter.ensureLoadedCalls)
        assertEquals(1, adapter.unloadCalls)
        assertFalse(adapter.isLoaded())
        assertFalse(lifecycle.isSlotResident(ModelSlot.EMBEDDING_ENGINE))
        assertFalse(coordinator.isSlotActive(ModelSlot.EMBEDDING_ENGINE))
    }

    @Test
    fun embedBatchAbortsDocumentsWhenNonNullQueryFailsAndSkipsLifecycleOnBlankInputs() = runTest {
        var readSnapshotCalls = 0
        val hardware = object : DeviceHardwareStatusProvider {
            override fun readSnapshot(): DeviceHardwareSnapshot {
                readSnapshotCalls++
                return DeviceHardwareSnapshot(4L * gb, ThermalModelLifecycleManager.THERMAL_STATUS_NONE, 80)
            }
        }
        val lifecycle = ThermalModelLifecycleManager(hardware, backgroundScope)
        var modelPathCalls = 0
        val adapter = FakeEmbeddingRuntimeAdapter { formatted ->
            if (formatted.startsWith("task: search query")) null else floatArrayOf(1f, 0f)
        }
        val engine = LiteRtEmbeddingEngine(
            modelPathProvider = {
                modelPathCalls++
                fakeEmbedModelFile.absolutePath
            },
            lifecycleManager = lifecycle,
            runtimeAdapter = adapter
        )

        // 1. Blank query short-circuits before touching hardware or model path
        val blankQueryRes = engine.embedBatch("   ", listOf(EmbeddingDocument("t", "body")))
        assertNull(blankQueryRes.queryEmbedding)
        assertEquals(listOf<FloatArray?>(null), blankQueryRes.documentEmbeddings)
        assertEquals(0, adapter.ensureLoadedCalls)
        assertEquals(0, modelPathCalls)
        assertEquals(0, readSnapshotCalls)

        // 2. Null query + all-blank documents short-circuits before touching hardware or model path
        val blankDocsRes = engine.embedBatch(null, listOf(EmbeddingDocument(" ", ""), EmbeddingDocument("", "  ")))
        assertNull(blankDocsRes.queryEmbedding)
        assertEquals(listOf<FloatArray?>(null, null), blankDocsRes.documentEmbeddings)
        assertEquals(0, adapter.ensureLoadedCalls)
        assertEquals(0, modelPathCalls)
        assertEquals(0, readSnapshotCalls)

        // 3. Non-null query returning null aborts all document embeddings
        val failedQueryRes = engine.embedBatch(
            "valid query",
            listOf(EmbeddingDocument("d1", "text 1"), EmbeddingDocument("d2", "text 2"))
        )
        assertNull(failedQueryRes.queryEmbedding)
        assertEquals(listOf<FloatArray?>(null, null), failedQueryRes.documentEmbeddings)
        assertEquals(1, adapter.inputs.size) // Only the query was attempted; 0 docs computed
        assertEquals(1, adapter.ensureLoadedCalls)
        assertEquals(1, adapter.unloadCalls)
        assertFalse(adapter.isLoaded())
    }

    @Test
    fun batchLifecycleRegressionBenchmarkFor35ItemToolAnd60ItemNoteBatches() = runTest {
        data class LifecycleCounts(
            val ensureLoaded: Int,
            val unload: Int,
            val readSnapshot: Int,
            val modelPath: Int
        )

        suspend fun measurePerItemBaseline(docCount: Int): LifecycleCounts {
            var readSnapshots = 0
            var modelPathCalls = 0
            val hardware = object : DeviceHardwareStatusProvider {
                override fun readSnapshot(): DeviceHardwareSnapshot {
                    readSnapshots++
                    return DeviceHardwareSnapshot(4L * gb, ThermalModelLifecycleManager.THERMAL_STATUS_NONE, 80)
                }
            }
            val lifecycle = ThermalModelLifecycleManager(hardware, backgroundScope)
            val coordinator = MultiModelCoordinator(hardware)
            val adapter = FakeEmbeddingRuntimeAdapter { floatArrayOf(1f, 0f) }
            val engine = LiteRtEmbeddingEngine(
                modelPathProvider = {
                    modelPathCalls++
                    fakeEmbedModelFile.absolutePath
                },
                lifecycleManager = lifecycle,
                runtimeAdapter = adapter,
                coordinator = coordinator
            )

            assertNotNull(engine.embedQuery("benchmark query"))
            repeat(docCount) { idx ->
                assertNotNull(engine.embedDocument("doc_$idx", "content $idx"))
            }
            return LifecycleCounts(
                ensureLoaded = adapter.ensureLoadedCalls,
                unload = adapter.unloadCalls,
                readSnapshot = readSnapshots,
                modelPath = modelPathCalls
            )
        }

        suspend fun measureBatchExecution(docCount: Int): LifecycleCounts {
            var readSnapshots = 0
            var modelPathCalls = 0
            val hardware = object : DeviceHardwareStatusProvider {
                override fun readSnapshot(): DeviceHardwareSnapshot {
                    readSnapshots++
                    return DeviceHardwareSnapshot(4L * gb, ThermalModelLifecycleManager.THERMAL_STATUS_NONE, 80)
                }
            }
            val lifecycle = ThermalModelLifecycleManager(hardware, backgroundScope)
            val coordinator = MultiModelCoordinator(hardware)
            val adapter = FakeEmbeddingRuntimeAdapter { floatArrayOf(1f, 0f) }
            val engine = LiteRtEmbeddingEngine(
                modelPathProvider = {
                    modelPathCalls++
                    fakeEmbedModelFile.absolutePath
                },
                lifecycleManager = lifecycle,
                runtimeAdapter = adapter,
                coordinator = coordinator
            )

            val docs = (0 until docCount).map { idx -> EmbeddingDocument("doc_$idx", "content $idx") }
            val result = engine.embedBatch("benchmark query", docs)
            assertNotNull(result.queryEmbedding)
            assertEquals(docCount, result.documentEmbeddings.count { it != null })
            assertFalse(adapter.isLoaded())
            return LifecycleCounts(
                ensureLoaded = adapter.ensureLoadedCalls,
                unload = adapter.unloadCalls,
                readSnapshot = readSnapshots,
                modelPath = modelPathCalls
            )
        }

        // 35-item tool batch (1 query + 34 tools)
        val toolBefore = measurePerItemBaseline(34)
        val toolAfter = measureBatchExecution(34)
        assertEquals(35, toolBefore.ensureLoaded)
        assertEquals(35, toolBefore.unload)
        assertEquals(35, toolBefore.modelPath)
        assertEquals(1, toolAfter.ensureLoaded)
        assertEquals(1, toolAfter.unload)
        assertEquals(1, toolAfter.modelPath)
        assertTrue(
            "35-item batch readSnapshot (${toolAfter.readSnapshot}) must be far below per-item (${toolBefore.readSnapshot})",
            toolAfter.readSnapshot <= 10 && toolBefore.readSnapshot >= 140
        )

        // 60-item note batch (1 query + 59 notes)
        val noteBefore = measurePerItemBaseline(59)
        val noteAfter = measureBatchExecution(59)
        assertEquals(60, noteBefore.ensureLoaded)
        assertEquals(60, noteBefore.unload)
        assertEquals(60, noteBefore.modelPath)
        assertEquals(1, noteAfter.ensureLoaded)
        assertEquals(1, noteAfter.unload)
        assertEquals(1, noteAfter.modelPath)
        assertTrue(
            "60-item batch readSnapshot (${noteAfter.readSnapshot}) must be far below per-item (${noteBefore.readSnapshot})",
            noteAfter.readSnapshot <= 12 && noteBefore.readSnapshot >= 240
        )
    }
}
