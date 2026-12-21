# raiton-auth — `@raiton/auth`

**Identity, organizations and access module for the Raiton framework.**

**English** | [Français](./README.fr.md)

> Status: **implemented** for Raiton `6.22.0-beta.48` (public API).
> The contractual reference remains [`specs/README.md`](./specs/README.md);
> the implementation covers capabilities 001 to 008, the adapter contract,
> the in-memory adapter, guards, CQRS, jobs, optional GraphQL, persistence
> generation and the Raiton CLI. Capabilities are designated by their
> **canonical name** (`identity`, `organizations`, `access-control`, …);
> the historical codes `001` to `007` are still accepted as aliases.

- **Standalone repository / binary**: `raiton-auth`
- **npm package**: [`@raiton/auth`](https://www.npmjs.com/package/@raiton/auth)
- **Framework-integrated command**: `bun raiton auth ...`
- **Target framework**: Raiton `6.22.0-beta.48` (latest published version) and later
  compatible versions, including the `raiton/auth`, `raiton/cqrs`, `raiton/queues`
  and `raiton/graphql` surfaces, decorated plugins and the `orm` configuration

```bash
bun add @raiton/auth
# or
npm install @raiton/auth
```

---

## Quick start

```bash
bun add @raiton/auth
bun raiton auth init --orm drizzle --dialect postgres --capabilities identity,organizations,access-control --with-persistence
# or, without --capabilities in a terminal: interactive selection
```

```ts
// raiton.config.ts
import {defineConfigSync} from "raiton/core"

export default defineConfigSync({
  orm: {type: "drizzle", directory: "source/database"},
  auth: {
    enabled: true,
    defaultStrategy: "jwt",
    strategies: {
      jwt: {type: "jwt", verify: "auth.jwt.verify"},
      local: {type: "local", verify: "auth.local.verify"},
      "api-key": {type: "api-key", verify: "auth.apiKey.verify"},
    },
  },
  cqrs: {enabled: true, idempotency: {enabled: true}},
})
```

```bash
export AUTH_ACCESS_TOKEN_SECRET="change-me-at-least-32-characters"
export AUTH_MFA_PEPPER="change-me"
export AUTH_EXPORT_SECRET="change-me-too"
```

The package also exposes a programmatic API:

```ts
import {AuthRuntime, createAuthKernel, MemoryAuthAdapter} from "@raiton/auth"

const auth = createAuthKernel(
  {mode: "single", capabilities: ["identity"]},
  {adapter: new MemoryAuthAdapter()},
)
AuthRuntime.use(auth)

const session = await auth.identity.signIn({
  identifier: "ada@example.com",
  password: "Password1",
})
```

The in-memory adapter is intended for tests and development. In production,
generate your ORM adapter with `generate persistence --all` then
`generate adapter`, and mount `AuthPlugin` (or let the package bridge discover
it via `package.json#raiton.artifacts`).

## Artifact Bridge

The Bolt is consumed through the Raiton **Artifact Bridge**, the default integration path. Its `package.json` declares:

```json
"raiton": { "artifacts": "./source/artifacts.ts" }
```

The bridge discovers and mounts `AuthPlugin`, the authentication, organization, access-control, preferences, federation, privacy and admin-user controllers, the maintenance scheduler and queue processors, the CQRS handlers, events, GraphQL resolvers and HTTP contracts. Application code does not call `app.register(new AuthPlugin())` or mount a controller manually. The programmatic plugin stays available through `@raiton/auth/plugin` for integrations outside the bridge.

## Purpose

`@raiton/auth` provides, as enableable capabilities, complete user and
organization management for a Raiton application:

- registration, sign-in, sessions, devices and account security;
- organizations and optional multi-tenancy, with hierarchy, invitations and API keys;
- hierarchical roles and per-domain CRUD permissions, extensible to business modules;
- user and organization preferences, scoped settings;
- OTP, MFA, WebAuthn and an OAuth2/OIDC server;
- consents, GDPR export/deletion, audit and activity;
- an initialization, generation, configuration, diagnostics, migration and
  administration CLI, built on Raiton's command system (`RaitonCommand`,
  `RaitonCommands`, `defineCli` and `main.console.ts`).

**Founding constraints**:

- `@raiton/auth` does not impose any ORM. The application chooses its ORM and
  provides — or generates — an adapter that implements the persistence contract.
- `@raiton/auth` does not implement a second request authentication engine. It
  relies on Raiton's authentication layer (`AuthManager`, Passport-compatible
  strategies, `@Authenticate`, `@CurrentUser`, cookie sessions, OpenAPI security
  schemes) and provides the business side: users, credentials, durable sessions,
  refresh tokens, organizations, RBAC, MFA, OAuth2/OIDC server and privacy.

### Canonical capabilities

| Canonical name | Historical code | Depends on | Content |
|---|---|---|---|
| `foundation` | `001` | — | Foundation, configuration, adapter, plugin, CQRS, queues, events |
| `identity` | `002` | `foundation` | Users, credentials, sessions, refresh tokens, devices |
| `organizations` | `003` | `foundation`, `identity` | Organizations, multi-tenancy, membership, invitations, API keys |
| `access-control` | `004` | `foundation`, `identity`, `organizations` | Hierarchical roles, permissions, guards, modules |
| `preferences` | `005` | `foundation`, `identity`, `organizations` | Preferences and scoped settings |
| `federation` | `006` | `foundation`, `identity`, `organizations`, `access-control` | OTP, MFA, WebAuthn, OAuth2/OIDC, federation |
| `privacy` | `007` | `foundation`, `identity`, `organizations` | Consents, GDPR, retention, audit, activity |

`foundation` is always active. Codes `001` to `007` and historical aliases
(`auth`, `org`, `rbac`, `settings`, `mfa`, `gdpr`, …) remain accepted on read,
but written configuration and CLI output use the canonical names.
The `008-cli-tooling` spec describes the CLI tooling: it is not a runtime flag,
since the CLI is always shipped with the package.

```bash
bun raiton auth capabilities list          # readable table
bun raiton auth capabilities list --json   # machine-readable inventory
bun raiton auth capabilities select --apply
bun raiton auth add identity organizations
bun raiton auth remove preferences
```

Without arguments, `init`, `add` and `remove` offer an interactive selection
(`inquirer`) when running in a terminal; `--yes`, `--json` and CI automatically
disable prompts.

For the chosen ORM and dialect, the CLI can generate the tables, entities,
repositories and migrations required by active capabilities, globally or
granularly per capability, entity and artifact. Generated files are an editable
baseline, marked and equipped with extension zones; developers can enrich them
without regeneration overwriting their changes. See
[`specs/ANNEXE-generation-persistance.md`](./specs/ANNEXE-generation-persistance.md).

---

## Division of responsibilities with Raiton

| Domain | Authority | Role of `@raiton/auth` |
|---------|----------|-------------------------|
| Request authentication decision, `401` challenges, `WWW-Authenticate` | Raiton (`AuthManager`, `@Authenticate`) | Provides credential verifiers and the business principal. |
| `local`, `jwt`, `api-key`, `oauth2`/`oidc`, `session` strategies | Raiton | Provides verifiers, account, role and tenant resolution. |
| Identity, credentials, passwords, PINs, devices | `@raiton/auth` `identity` capability | Source of truth and business flows. |
| Durable sessions, rotating refresh tokens and revocation | `@raiton/auth` `identity` capability | Source of truth; the Raiton cookie session remains an optional layer. |
| Organizations, tenant, membership, API keys | `@raiton/auth` `organizations` and `access-control` capabilities | Tenant and permission resolution after authentication. |
| Roles, permissions, business `403` decisions | `@raiton/auth` `access-control` capability | Evaluates permissions on the Raiton principal. |
| OAuth2/OIDC server, TOTP, WebAuthn, recovery codes | `@raiton/auth` `federation` capability | Provides flows and persistence. |
| Federation to an external provider | Raiton (`oauth2`/`oidc` strategy) | Provides the verifier and account linking. |
| Consents, export, deletion, audit | `@raiton/auth` `privacy` capability | Source of truth and compliance evidence. |
| Browser sessions, signed cookie, CSRF | Raiton | `@raiton/auth` can provide a store backed by `AuthSession`. |
| Imperative use cases, authorization and idempotency | Raiton (`raiton/cqrs`) | `@raiton/auth` declares one command/query per action; REST, GraphQL and CLI delegate to the same handler. |
| Asynchronous effects (notifications, exports, deletions, webhooks) | Raiton (`raiton/queues`) | `@raiton/auth` provides processors and business rules; retry, DLQ and the memory/Redis backend are Raiton's. |
| GraphQL surface | Raiton (`raiton/graphql`) | Optional; resolvers delegate to the same use cases and guards as REST. |
| Module mounting | Raiton (`@Plugin`, `.plugin.ts`, bridge) | Idempotent plugin, discoverable by scan, bridge or explicit registration. |
| Persistence choice | Raiton (`orm` / `RaitonConfig.getOrm()`) | The CLI and generation share the same ORM, directory and token; the framework does not load the ORM. |

Details of the primitives and integration rules are in
[`specs/ANNEXE-reference-raiton.md`](./specs/ANNEXE-reference-raiton.md).

---

## Documentation

| Document | Content |
|----------|---------|
| [`specs/README.md`](./specs/README.md) | Vision, capabilities, tenant modes, reference journeys |
| [`specs/ANNEXE-reference-lior.md`](./specs/ANNEXE-reference-lior.md) | Detailed mapping to the Lior foundation, preserved invariants, discarded elements |
| [`specs/ANNEXE-reference-raiton.md`](./specs/ANNEXE-reference-raiton.md) | Raiton 6.15 building blocks reused: Passport authentication and `raiton/auth`, principal, sessions, decorated plugins, CLI, contracts, CQRS, queues, GraphQL, events, ORM, cache, scheduler, observability, MCP |
| [`specs/001-raiton-auth-foundation/spec.md`](./specs/001-raiton-auth-foundation/spec.md) | Foundation, configuration, `orm`, decorated plugin, adapter, CQRS, queues, `AuthManager` integration, events |
| [`specs/002-identity-sessions/spec.md`](./specs/002-identity-sessions/spec.md) | Users, credentials, sessions, devices, account security |
| [`specs/003-organizations-multitenancy/spec.md`](./specs/003-organizations-multitenancy/spec.md) | Organizations, multi-tenancy, membership, invitations, API keys |
| [`specs/004-access-control/spec.md`](./specs/004-access-control/spec.md) | Roles, permissions, guards, namespaced modules |
| [`specs/005-preferences-settings/spec.md`](./specs/005-preferences-settings/spec.md) | Preferences and scoped settings |
| [`specs/006-federation-mfa/spec.md`](./specs/006-federation-mfa/spec.md) | OTP, MFA, WebAuthn, OAuth2/OIDC, federation |
| [`specs/007-privacy-audit/spec.md`](./specs/007-privacy-audit/spec.md) | Consents, GDPR, retention, audit, activity |
| [`specs/008-cli-tooling/spec.md`](./specs/008-cli-tooling/spec.md) | CLI, generators, diagnostics, migration, administration, `auth`/`queue`/`cqrs`/`graphql` composition |
| [`specs/ANNEXE-generation-persistance.md`](./specs/ANNEXE-generation-persistance.md) | Canonical model, table/entity/repository catalogue and granular generation per ORM |
| [`docs/errors.md`](./docs/errors.md) | Stable error codes, HTTP statuses and meanings ([French version](./docs/errors.fr.md)) |
| [`.specify/memory/constitution.md`](./.specify/memory/constitution.md) | Non-negotiable principles and governance |

Each feature also has a quality checklist in
`specs/NNN-<name>/checklists/requirements.md`.

The specification documents in `specs/` are currently maintained in French; the
README and the error catalogue are available in both English and French.

---

## Delivered implementation

| Domain | Location |
|---------|-------------|
| Contracts, types, errors, configuration | `source/types.ts`, `source/errors.ts`, `source/config.ts` |
| Kernel and in-memory adapter | `source/kernel.ts`, `source/adapters/memory.ts` |
| Identity, sessions, PIN, administration | `source/services/identity.ts` |
| Organizations, invitations, API keys | `source/services/organization.ts` |
| RBAC, default roles, namespaced modules | `source/services/access-control.ts` |
| Preferences, typed settings and secrets | `source/services/preferences.ts` |
| OTP, TOTP, WebAuthn, OAuth2/OIDC | `source/services/federation.ts` |
| Consents, GDPR, audit, activity | `source/services/privacy.ts` |
| Raiton business events | `source/events.ts` |
| CQRS (contracts and single handlers) | `source/cqrs/` |
| `@Tenant`, `@Can`, `@CanAny`, `@CanAll` decorators | `source/decorators.ts` |
| `local`, `jwt`, `api-key` verifiers | `source/verifiers.ts` |
| Idempotent plugin, health check, bridge | `source/plugin.ts`, `source/artifacts.ts` |
| REST | `source/controllers/` |
| Optional delegated GraphQL | `source/graphql/resolvers.ts` |
| Jobs and scheduled tasks | `source/jobs.ts` |
| Canonical model and ORM generation | `source/persistence/` |
| `RaitonCommand` CLI / `auth` facade | `source/commands/`, `source/cli/` |
| Standalone `raiton-auth` binary | `source/bin/` |

### CLI surface

```bash
bun raiton auth init|add|remove|configure|generate|doctor|migrate|seed
bun raiton auth capabilities list|select
bun raiton auth user|org|invitation|role|session|key|openapi|upgrade
raiton-auth doctor --json
```

Commands share the same code as the Raiton facade, produce a single JSON
document on `stdout` and use Raiton exit codes `0` to `4`
(extensions `5` operation refused, `10` internal error).

### Tests

```bash
bun test tests
bun run typecheck
```

---

## Deployment modes

| Mode | Description |
|------|-------------|
| **Single-tenant** (default) | A single space; no organization required. |
| **Mandatory multi-tenant** | Each user belongs to at least one organization; each scoped route resolves a verified tenant. |
| **Hybrid** | Implicit personal space + optional organizations. |

In every mode, the effective tenant is resolved server-side and data is isolated.

---

## Commands and Raiton integration

`@raiton/auth` commands do not form a parallel CLI. They reuse Raiton's public
model:

- each top-level command is a class extending `RaitonCommand`;
- it is exported by default from a `<name>.command.ts` file;
- it is discovered by the `raiton` binary (project commands in
  `.raiton/cli/commands`, then packages listed in `main.console.ts`) or by the
  `RaitonCommands` harvester of the standalone `raiton-auth` binary;
- the package exposes its CLI entry via `main.console.ts` / `package.json#raiton.cli` /
  `exports["./cli"]`, using `defineCli`;
- a fallback registry (`commands.registry.ts`) covers the packaged standalone binary;
- the `raiton-auth` binary provides the bootstrapper (Raiton configuration, harvester,
  argument parsing) for environments without a Raiton project;
- the `raiton` binary and the framework's `node_modules` directory are never modified;
- the native `auth` command (`strategies`, `routes`, `check`) is extended by the package:
  its subcommands (`init`, `doctor`, `user`, …) are added without re-registering the root;
- `auth doctor` composes `raiton auth check`, `raiton cqrs check`, `raiton queue` and
  `raiton graphql check` when available.

`bun raiton auth ...` is therefore natively supported by the framework starting
from `6.15.0-beta.34`, without a dedicated bootstrapper. The project enables the
module with:

```ts
// project main.console.ts
import {defineCli} from "raiton/core"

export default defineCli({
  packages: ["@raiton/auth"],
})
```

Application commands generated by `bun raiton auth generate command` are written
to `.raiton/cli/commands/` and follow the same contract. See
[`specs/ANNEXE-reference-raiton.md`](./specs/ANNEXE-reference-raiton.md)
and [`specs/008-cli-tooling/spec.md`](./specs/008-cli-tooling/spec.md#intégration-au-système-de-commandes-raiton)
for the detailed contract.

---

## Capability status

| Capability | Code | Status |
|----------|------|------|
| `foundation` — foundation, configuration, adapter, plugin, events, CQRS, queues | 001 | delivered |
| `identity` — identity, credentials, sessions, devices, account security | 002 | delivered |
| `organizations` — organizations, multi-tenancy, invitations, API keys | 003 | delivered |
| `access-control` — RBAC, hierarchical roles, permissions, modules | 004 | delivered |
| `preferences` — preferences, typed settings, secrets, export/import | 005 | delivered |
| `federation` — OTP, TOTP, WebAuthn, OAuth2/OIDC, federation | 006 | delivered |
| `privacy` — consents, GDPR, export, deletion, audit, activity | 007 | delivered |
| `008-cli-tooling` — CLI, generators, diagnostics, migration, administration | 008 | delivered (tooling, not a runtime flag) |

Optional surfaces (CQRS, queues, GraphQL) delegate to the same services and
guards; they create neither a second bus nor a second authentication engine.

---

## Guiding principles

1. **No imposed ORM** — adapter contract, in-memory test adapter.
2. **Fail-closed security** — no default secrets, no silent denial.
3. **Optional but isolated multi-tenancy** — single-tenant mode remains the default.
4. **Capability-based modularity** — each feature is enabled independently.
5. **Specification and tests first** — no implementation without a validated spec.
6. **CLI-first** — scriptable installation and administration.
7. **Privacy and audit by design** — consents, retention, traceability.
8. **Controlled compatibility** — semver, migrations and breaking-change guides.
9. **Native Raiton integration** — the request authentication layer, strategies,
   principal, cookie sessions and OpenAPI schemes are the framework's;
   `@raiton/auth` brings the identity and access business rules.

See the [constitution](./.specify/memory/constitution.md) for the normative version.

---

## License

To be defined at implementation time (MIT recommended, consistent with Raiton).
