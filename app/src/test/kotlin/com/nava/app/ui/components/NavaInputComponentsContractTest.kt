package com.nava.app.ui.components

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

/**
 * Contract tests enforcing that all Compose text inputs in Nava route through the shared
 * accessible [NavaTextField] and [NavaCommandInput] composables and that all required label
 * string resources exist across every supported locale.
 */
class NavaInputComponentsContractTest {

    private val locales = listOf("values", "values-ar", "values-es", "values-fr", "values-tr")

    @Test
    fun noDirectOutlinedTextFieldOrBasicTextFieldOutsideSharedComponents() {
        val mainKotlinDir = resolveMainKotlinDir()
        val componentsDir = File(mainKotlinDir, "com/nava/app/ui/components").canonicalFile
        val forbiddenPattern = Regex("""\b(OutlinedTextField|BasicTextField)\s*\(""")

        val violations = mutableListOf<String>()
        mainKotlinDir.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .filter { !it.canonicalFile.startsWith(componentsDir) }
            .forEach { file ->
                val text = file.readText()
                if (forbiddenPattern.containsMatchIn(text)) {
                    violations += file.relativeTo(mainKotlinDir).path
                }
            }

        assertTrue(
            "Direct OutlinedTextField/BasicTextField call sites found outside ui/components/: $violations",
            violations.isEmpty()
        )
    }

    @Test
    fun allInputLabelStringResourcesExistAndAreNonEmptyAcrossAllFiveLocales() {
        val resDir = resolveResDir()
        val requiredLabelKeys = listOf(
            "hub_command_label",
            "language_search_label",
            "profile_installed_apps_search_label",
            "watcher_keywords_label",
            "watcher_sender_label",
            "watcher_app_label"
        )

        for (localeDir in locales) {
            val file = File(resDir, "$localeDir/strings.xml")
            assertTrue("Expected strings.xml at ${file.absolutePath}", file.exists())
            val parsed = parseStringsXml(file)
            for (key in requiredLabelKeys) {
                val value = parsed[key]
                assertTrue(
                    "Missing or blank label resource '$key' in $localeDir/strings.xml",
                    !value.isNullOrBlank()
                )
            }
        }
    }

    private fun resolveMainKotlinDir(): File {
        val candidates = listOf(
            File("src/main/kotlin"),
            File("app/src/main/kotlin"),
            File("../app/src/main/kotlin")
        )
        return candidates.firstOrNull { it.exists() && it.isDirectory }
            ?: error("Could not resolve app/src/main/kotlin from ${File(".").absolutePath}")
    }

    private fun resolveResDir(): File {
        val candidates = listOf(
            File("src/main/res"),
            File("app/src/main/res"),
            File("../app/src/main/res")
        )
        return candidates.firstOrNull { it.exists() && it.isDirectory }
            ?: error("Could not resolve app/src/main/res from ${File(".").absolutePath}")
    }

    private fun parseStringsXml(file: File): Map<String, String> {
        val factory = DocumentBuilderFactory.newInstance()
        val builder = factory.newDocumentBuilder()
        val doc = builder.parse(file)
        val stringNodes = doc.getElementsByTagName("string")
        val result = mutableMapOf<String, String>()
        for (i in 0 until stringNodes.length) {
            val element = stringNodes.item(i) as Element
            result[element.getAttribute("name")] = element.textContent
        }
        return result
    }
}
