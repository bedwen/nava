package com.nava.core.ai.pruner

import com.nava.core.ai.embedding.EmbeddingRuntimeAdapter
import com.nava.core.ai.embedding.LiteRtEmbeddingEngine
import com.nava.core.ai.lifecycle.DeviceHardwareSnapshot
import com.nava.core.ai.lifecycle.DeviceHardwareStatusProvider
import com.nava.core.ai.lifecycle.ModelSlot
import com.nava.core.ai.lifecycle.MultiModelCoordinator
import com.nava.core.ai.lifecycle.ThermalModelLifecycleManager
import com.nava.core.ai.testing.CoreAiTestFixtures
import com.nava.domain.ai.EmbeddingPort
import com.nava.domain.ai.IntentRequest
import com.nava.domain.tool.ToolCategory
import com.nava.domain.tool.ToolMetadata
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DynamicToolPrunerTest {

    private val pruner = DynamicToolPruner(minTools = 3, maxTools = 5)
    private val allTools = CoreAiTestFixtures.canonicalTools()

    @Test
    fun selectsThreeToFiveToolsDeterministically() {
        val request = IntentRequest(
            requestId = "req-1",
            rawUtterance = "Set an alarm for 07:30 tomorrow",
            issuedAtEpochMs = 1_000L
        )

        val firstRun = pruner.prune(request, allTools)
        val secondRun = pruner.prune(request, allTools)

        assertEquals(firstRun, secondRun)
        assertTrue(firstRun.size in 3..5)
        assertEquals("set_alarm", firstRun.first().name)
    }

    @Test
    fun ranksRelevantToolsHighestAcrossCategories() {
        val commRequest = IntentRequest(
            requestId = "req-comm",
            rawUtterance = "Send sms draft message to +1 555 234 5678",
            issuedAtEpochMs = 2_000L
        )
        val commTools = pruner.prune(commRequest, allTools)
        assertEquals("create_sms_draft", commTools.first().name)

        val settingsRequest = IntentRequest(
            requestId = "req-settings",
            rawUtterance = "Adjust volume level to 80% and enable do not disturb",
            issuedAtEpochMs = 3_000L
        )
        val settingsTools = pruner.prune(settingsRequest, allTools)
        val topTwoNames = settingsTools.take(2).map { it.name }.toSet()
        assertTrue("set_volume" in topTwoNames)
        assertTrue("set_dnd" in topTwoNames)

        val notesRequest = IntentRequest(
            requestId = "req-notes",
            rawUtterance = "Save a note with title meeting summary",
            issuedAtEpochMs = 4_000L
        )
        val notesTools = pruner.prune(notesRequest, allTools)
        assertEquals("save_note", notesTools.first().name)
    }

    @Test
    fun handlesFewerThanThreeAvailableToolsGracefully() {
        val subset = listOf(CoreAiTestFixtures.SET_ALARM_TOOL, CoreAiTestFixtures.SET_TIMER_TOOL)
        val request = IntentRequest(
            requestId = "req-small",
            rawUtterance = "Set timer for 5 minutes",
            issuedAtEpochMs = 5_000L
        )

        val pruned = pruner.prune(request, subset)
        assertEquals(2, pruned.size)
        assertEquals(emptyList<Any>(), pruner.prune(request, emptyList()))
    }

    @Test
    fun selectCategoryBucketMapsCleanlyToFourKvCacheBuckets() {
        val timeBucket = pruner.selectCategoryBucket(
            IntentRequest("r1", "Set alarm for 07:30", issuedAtEpochMs = 1L),
            allTools
        )
        val commBucket = pruner.selectCategoryBucket(
            IntentRequest("r2", "Send sms message to +1 555 987 6543", issuedAtEpochMs = 1L),
            allTools
        )
        val settingsBucket = pruner.selectCategoryBucket(
            IntentRequest("r3", "Change volume to 50% and launch spotify", issuedAtEpochMs = 1L),
            allTools
        )
        val notesBucket = pruner.selectCategoryBucket(
            IntentRequest("r4", "Save note body for /docs/report.txt", issuedAtEpochMs = 1L),
            allTools
        )

        assertEquals(ToolCategory.TIME_CALENDAR, timeBucket)
        assertEquals(ToolCategory.COMMUNICATION, commBucket)
        assertEquals(ToolCategory.DEVICE_SETTINGS, settingsBucket)
        assertEquals(ToolCategory.NOTES_FILES, notesBucket)
    }

    @Test
    fun pruneWithSemanticBoostSurfacesParaphrasedToolsCachesEmbeddingsAndRespectsThreshold() = runTest {
        var docEmbedCalls = 0
        val fakeEmbeddingPort = object : EmbeddingPort {
            override suspend fun isEmbeddingModelAvailable(): Boolean = true

            override suspend fun embedQuery(query: String): FloatArray? {
                return when {
                    query.contains("wake me up", ignoreCase = true) -> floatArrayOf(1f, 0f, 0f)
                    else -> floatArrayOf(0f, 0f, 1f)
                }
            }

            override suspend fun embedDocument(title: String, text: String): FloatArray? {
                docEmbedCalls++
                return when (title) {
                    "set_alarm" -> floatArrayOf(0.85f, 0.52f, 0f) // cosine with wake query = 0.85 >= 0.42
                    "set_dnd" -> floatArrayOf(0.20f, 0.98f, 0f)   // cosine = 0.20 < 0.42
                    else -> floatArrayOf(0f, 1f, 0f)              // cosine = 0.0 < 0.42
                }
            }

            override suspend fun unloadEmbeddingModel() {}
        }

        // Lexical signal alone has zero overlap with "wake me up at dawn" if we use "rooster crowing"
        val paraphraseReq = IntentRequest(
            requestId = "sem-1",
            rawUtterance = "Wake me up before sunrise",
            issuedAtEpochMs = 100L
        )
        assertFalse(pruner.pruneWithSignal(paraphraseReq, allTools).hasActionIntent)

        val boosted = pruner.pruneWithSemanticBoost(
            request = paraphraseReq,
            availableTools = allTools,
            embeddingPort = fakeEmbeddingPort
        )
        assertTrue(boosted.hasActionIntent)
        assertEquals("set_alarm", boosted.tools.first().name)
        assertEquals(allTools.size, docEmbedCalls)

        // Second call reuses cached tool embeddings
        pruner.pruneWithSemanticBoost(
            request = paraphraseReq,
            availableTools = allTools,
            embeddingPort = fakeEmbeddingPort
        )
        assertEquals(allTools.size, docEmbedCalls)

        // Pure chat query with cosine < 0.42 stays non-action
        val chatResult = pruner.pruneWithSemanticBoost(
            request = IntentRequest("sem-chat", "Explain photosynthesis briefly", issuedAtEpochMs = 200L),
            availableTools = allTools,
            embeddingPort = fakeEmbeddingPort
        )
        assertFalse(chatResult.hasActionIntent)
        assertTrue(chatResult.tools.isEmpty())
    }

    @Test
    fun coldPrune34ToolsTriggersSingleLifecycleAcrossConstrainedProfiles() = runTest {
        val gb = 1024L * 1024L * 1024L
        val tempDir = Files.createTempDirectory("nava_pruner_batch_test").toFile()
        try {
            val fakeModelFile = File(tempDir, "embeddinggemma-300M-seq512.litertlm").apply {
                writeBytes(byteArrayOf(1, 2, 3, 4))
            }
            val tools34 = buildThirtyFourTools()
            assertEquals(34, tools34.size)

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
                var ensureLoadedCalls = 0
                var unloadCalls = 0
                var loaded = false
                val runtimeAdapter = object : EmbeddingRuntimeAdapter {
                    override fun isLoaded(): Boolean = loaded
                    override suspend fun ensureLoaded(modelPath: String) {
                        ensureLoadedCalls++
                        loaded = true
                    }

                    override suspend fun computeEmbedding(formattedInput: String): FloatArray? {
                        return when {
                            formattedInput.startsWith("task: search query") -> floatArrayOf(1f, 0f, 0f)
                            formattedInput.startsWith("title: set_alarm ") -> floatArrayOf(0.85f, 0.52f, 0f)
                            formattedInput.startsWith("title: synthetic_tool_02 ") -> floatArrayOf(0.60f, 0.80f, 0f)
                            formattedInput.startsWith("title: synthetic_tool_01 ") -> floatArrayOf(0.60f, 0.80f, 0f)
                            else -> floatArrayOf(0f, 1f, 0f)
                        }
                    }

                    override suspend fun unload() {
                        unloadCalls++
                        loaded = false
                    }
                }
                val engine = LiteRtEmbeddingEngine(
                    modelPathProvider = {
                        modelPathCalls++
                        fakeModelFile.absolutePath
                    },
                    lifecycleManager = lifecycle,
                    runtimeAdapter = runtimeAdapter,
                    coordinator = coordinator
                )

                val coldPruner = DynamicToolPruner(minTools = 3, maxTools = 5)
                val request = IntentRequest(
                    requestId = "batch-34-$label",
                    rawUtterance = "Wake me up before sunrise",
                    issuedAtEpochMs = 1_000L
                )

                val result = coldPruner.pruneWithSemanticBoost(
                    request = request,
                    availableTools = tools34,
                    embeddingPort = engine
                )

                assertTrue("$label: semantic boost must detect action intent", result.hasActionIntent)
                assertEquals("$label: set_alarm must rank first", "set_alarm", result.tools[0].name)
                assertEquals(
                    "$label: equal semantic scores must tie-break alphabetically",
                    listOf("synthetic_tool_01", "synthetic_tool_02"),
                    listOf(result.tools[1].name, result.tools[2].name)
                )
                assertEquals("$label: ensureLoaded must run once", 1, ensureLoadedCalls)
                assertEquals("$label: modelPathProvider must run once", 1, modelPathCalls)
                assertEquals("$label: unload must run once", 1, unloadCalls)
                assertFalse("$label: engine must unload immediately on constrained device", runtimeAdapter.isLoaded())
                assertFalse("$label: lifecycle slot must not stay resident", lifecycle.isSlotResident(ModelSlot.EMBEDDING_ENGINE))
                assertFalse("$label: coordinator slot must not stay active", coordinator.isSlotActive(ModelSlot.EMBEDDING_ENGINE))
                assertTrue("$label: readSnapshot must be bounded (was $readSnapshotCalls)", readSnapshotCalls <= 10)
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    private fun buildThirtyFourTools(): List<ToolMetadata> {
        val base = allTools.toMutableList()
        val template = allTools.first()
        var idx = 1
        while (base.size < 34) {
            val padded = idx.toString().padStart(2, '0')
            base.add(
                template.copy(
                    name = "synthetic_tool_$padded",
                    description = "Auxiliary utility action number $padded",
                    category = ToolCategory.DEVICE_SETTINGS,
                    fields = emptyList(),
                    schemaVersion = 1
                )
            )
            idx++
        }
        return base
    }
}
