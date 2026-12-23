# Changelog

All notable changes to `@raiton/auth` are documented here.

## 0.1.3 — 2026-12-23

### Added

- Decorated mountable artifacts (controllers, CQRS handlers, GraphQL resolvers, MCP servers, schedulers and queue processors) with `@Hookable()` so host applications can observe them with `@HookFor` hooks, plus `tests/hookable.test.ts`.

### Changed

- Raised the Raiton target framework range to `6.23.2-beta.51` across the manifest, configuration and documentation.
- Aligned bilingual documentation with English as the default version.

## 0.1.2 — 2026-12-21

### Changed

- Raised the Raiton target framework range to `^6.22.0-beta.48` across the manifest and documentation.
