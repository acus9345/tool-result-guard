# Changelog

All notable changes to this project are documented here. This project follows [Semantic Versioning](https://semver.org/).

## [0.1.1] - 2026-12-27

### Changed

- Needs `injection-scan` 0.1.3, which no longer removes visible content that only mentions "hidden" in an attribute, keeps joiners in Persian and Hindi text, and is fast on inputs that took seconds.

### Fixed

- `guard.tools()` guards tools made with the OpenAI Agents SDK's `tool()`. They have `invoke` instead of `execute`, so they were returned unguarded without a warning.
- `guard.tools()` guards every update of a Vercel AI SDK tool that streams from an async generator. Before, the model got an empty object instead of the result.
- The `redact` action removes every suspicious passage. An attack repeated more than 20 times got through after the 20th.

## [0.1.0] - 2026-10-29

### Added

- `createGuard(options)` with `check()`, `value()`, `wrapTool()`, `tools()`, `mcpResult()` and `mcpClient()`.
- Policy per risk level with the actions `pass`, `flag`, `sanitize`, `redact`, `wrap` and `block`. Default: pass clean text, sanitize low, wrap medium, block high.
- `onDetect` hook, custom `blockMessage`, `throwOnBlock` with `GuardBlockedError`, and injection-scan options via `scan`.
- `guardText()` and `redact()` helpers.

[0.1.1]: https://github.com/acus9345/tool-result-guard/releases/tag/v0.1.1
[0.1.0]: https://github.com/acus9345/tool-result-guard/releases/tag/v0.1.0
