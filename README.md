# nava

An offline Android assistant that runs Gemma 4 on-device under a zero-trust security model. It never requests the `INTERNET` permission, uses no third-party runtime libraries, and enforces tool-call boundaries in Kotlin rather than in prompts.

> **Status (Nov 2026):** Paused and not production-ready. Small on-device models still struggle with reliable tool calling, and the security review bar is too heavy for a single maintainer. The latest changes have not gone through Gate 2 (red-team) or Gate 3 (principal) review. Do not use this code to protect real personal data. See [Why it's paused](#why-its-paused) and [STATUS.md](STATUS.md).

## Core design

- **No `INTERNET` permission, ever.** Models are imported via Android's Storage Access Framework with streaming SHA-256 verification.
- **No third-party runtime dependencies.** Built only on the Android SDK, Kotlin stdlib/coroutines, `androidx.*`, and Google's LiteRT-LM runtime.
- **Default-deny capabilities.** Every app, notification source, folder, and feature starts blocked. Five switches (`NOTIFICATION_READ`, `DATA_READ`, `CREATE_DRAFT`, `MODIFY_DELETE_SEND`, `APP_LAUNCH`) are checked per target.
- **Kotlin-enforced taint tracking.** Only direct user input can authorize tool calls. Text from notifications, messages, files, or shares is tagged `UNTRUSTED_EXTERNAL` and cannot trigger tools or sensitive actions.
- **3-tier hybrid router.** Deterministic Tier 1 rule packs (< 2 ms) handle common commands first, followed by a Tier 2 HMAC skeleton cache, Tier 2.5 FunctionGemma 270M, and Tier 3 Gemma 4 (`E2B` / `E4B`) only as a fallback. EmbeddingGemma handles local semantic search.
- **Zero-jank UI canvas.** Single hardware-accelerated Compose canvas, no draw-loop allocations, 0 FPS when idle.

## Architecture

Five Gradle modules with dependencies pointing inward to `:domain`:

```text
:app                    Jetpack Compose UI, Neural Canvas, MVI ViewModels, AppContainer DI
  |-- :feature-
