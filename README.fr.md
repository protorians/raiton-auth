# raiton-auth — `@raiton/auth`

**Module d'identité, d'organisations et d'accès pour le framework Raiton.**

[English](./README.md) | **Français**

> Statut : **implémenté** pour Raiton `6.20.1-beta.42` (API publique).
> La référence contractuelle reste [`specs/README.md`](./specs/README.md) ;
> l'implémentation couvre les capacités 001 à 008, le contrat d'adaptateur,
> l'adaptateur mémoire, les gardes, le CQRS, les jobs, GraphQL optionnel, la
> génération de persistance et la CLI Raiton. Les capacités sont désignées par
> leur **nom canonique** (`identity`, `organizations`, `access-control`, …) ;
> les codes historiques `001` à `007` restent acceptés comme alias.

- **Dépôt / binaire autonome** : `raiton-auth`
- **Paquet npm** : [`@raiton/auth`](https://www.npmjs.com/package/@raiton/auth)
- **Commande intégrée au framework** : `bun raiton auth ...`
- **Framework cible** : Raiton `6.20.1-beta.42` (dernière version publiée) et versions
  ultérieures compatibles, y compris les surfaces `raiton/auth`, `raiton/cqrs`,
  `raiton/queues` et `raiton/graphql`, les plugins décorés et la configuration `orm`

```bash
bun add @raiton/auth
# ou
npm install @raiton/auth
```

---

## Démarrage rapide

```bash
bun add @raiton/auth
bun raiton auth init --orm drizzle --dialect postgres --capabilities identity,organizations,access-control --with-persistence
# ou, sans --capabilities dans un terminal : sélection interactive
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

Le package expose aussi une API programmatique :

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

L'adaptateur mémoire sert aux tests et au développement. En production, générez
l'adaptateur de votre ORM avec `generate persistence --all` puis
`generate adapter`, et montez `AuthPlugin` (ou laissez le bridge de package le
découvrir via `package.json#raiton.artifacts`).

## Artifact Bridge

Le Bolt se consomme via l'**Artifact Bridge** Raiton, chemin d'intégration par défaut. Son `package.json` déclare :

```json
"raiton": { "artifacts": "./source/artifacts.ts" }
```

Le bridge découvre et monte `AuthPlugin`, les contrôleurs d'authentification, d'organisation, de contrôle d'accès, de préférences, de fédération, de confidentialité et d'administration des utilisateurs, le scheduler de maintenance et les processeurs de queue, les handlers CQRS, les événements, les resolvers GraphQL et les contrats HTTP. Le code applicatif n'appelle pas `app.register(new AuthPlugin())` et ne monte aucun contrôleur à la main. Le plugin programmatique reste disponible via `@raiton/auth/plugin` pour les intégrations hors bridge.

## Objectif

`@raiton/auth` fournit, sous forme de capacités activables, la gestion complète des
utilisateurs et des organisations pour une application Raiton :

- inscription, connexion, sessions, appareils et sécurité du compte ;
- organisations et multi-tenant optionnel, avec hiérarchie, invitations et clés API ;
- rôles hiérarchiques et permissions CRUD par domaine, extensibles aux modules métier ;
- préférences utilisateur et organisation, réglages à portée ;
- OTP, MFA, WebAuthn et serveur OAuth2/OIDC ;
- consentements, export/suppression RGPD, audit et activité ;
- CLI d'initialisation, de génération, de configuration, de diagnostic, de migration et
  d'administration, conçue sur le système de commandes de Raiton (`RaitonCommand`,
  `RaitonCommands`, `defineCli` et `main.console.ts`).

**Contraintes fondatrices** :

- `@raiton/auth` n'impose aucun ORM. L'application choisit son ORM et fournit — ou
  génère — un adaptateur qui implémente le contrat de persistance.
- `@raiton/auth` n'implémente pas un second moteur d'authentification de requête. Il
  s'appuie sur la couche d'authentification de Raiton (`AuthManager`, stratégies
  Passport-compatibles, `@Authenticate`, `@CurrentUser`, sessions cookie, schémas de
  sécurité OpenAPI) et fournit la partie métier : utilisateurs, credentials, sessions
  durables, refresh tokens, organisations, RBAC, MFA, OAuth2/OIDC serveur et vie privée.

### Capacités canoniques

| Nom canonique | Code historique | Dépend de | Contenu |
|---|---|---|---|
| `foundation` | `001` | — | Socle, configuration, adaptateur, plugin, CQRS, files, événements |
| `identity` | `002` | `foundation` | Utilisateurs, credentials, sessions, refresh tokens, appareils |
| `organizations` | `003` | `foundation`, `identity` | Organisations, multi-tenant, appartenance, invitations, clés API |
| `access-control` | `004` | `foundation`, `identity`, `organizations` | Rôles hiérarchiques, permissions, gardes, modules |
| `preferences` | `005` | `foundation`, `identity`, `organizations` | Préférences et réglages à portée |
| `federation` | `006` | `foundation`, `identity`, `organizations`, `access-control` | OTP, MFA, WebAuthn, OAuth2/OIDC, fédération |
| `privacy` | `007` | `foundation`, `identity`, `organizations` | Consentements, RGPD, rétention, audit, activité |

`foundation` est toujours active. Les codes `001` à `007` et les alias historiques
(`auth`, `org`, `rbac`, `settings`, `mfa`, `gdpr`, …) restent acceptés à la lecture,
mais la configuration écrite et les sorties CLI utilisent les noms canoniques.
La spec `008-cli-tooling` décrit l'outillage CLI : elle n'est pas un flag runtime, la
CLI étant toujours livrée avec le paquet.

```bash
bun raiton auth capabilities list          # tableau lisible
bun raiton auth capabilities list --json   # inventaire machine
bun raiton auth capabilities select --apply
bun raiton auth add identity organizations
bun raiton auth remove preferences
```

Sans argument, `init`, `add` et `remove` proposent une sélection interactive
(`inquirer`) lorsqu'ils tournent dans un terminal ; `--yes`, `--json` et la CI
désactivent automatiquement les questions.

La CLI peut générer, pour l'ORM et le dialecte choisis, les tables, entités, dépôts et
migrations nécessaires aux capacités actives, globalement ou de façon granulaire par
capacité, entité et artefact. Les fichiers produits sont une base éditable, marquée et
dotée de zones d'extension ; le développeur les enrichit sans que la régénération écrase
ses modifications. Voir
[`specs/ANNEXE-generation-persistance.md`](./specs/ANNEXE-generation-persistance.md).

---

## Répartition avec Raiton

| Domaine | Autorité | Rôle de `@raiton/auth` |
|---------|----------|-------------------------|
| Décision d'authentification d'une requête, challenges `401`, `WWW-Authenticate` | Raiton (`AuthManager`, `@Authenticate`) | Fournit les vérificateurs de credentials et le principal métier. |
| Stratégies `local`, `jwt`, `api-key`, `oauth2`/`oidc`, `session` | Raiton | Fournit les vérificateurs, la résolution du compte, des rôles et du tenant. |
| Identité, credentials, mots de passe, PIN, appareils | `@raiton/auth` capacité `identity` | Source de vérité et parcours métier. |
| Sessions durables, refresh tokens rotatifs et révocation | `@raiton/auth` capacité `identity` | Source de vérité ; la session cookie Raiton reste une couche optionnelle. |
| Organisations, tenant, appartenance, clés API | `@raiton/auth` capacités `organizations` et `access-control` | Résolution du tenant et des permissions après authenticité. |
| Rôles, permissions, décisions `403` métier | `@raiton/auth` capacité `access-control` | Évalue les permissions sur le principal Raiton. |
| OAuth2/OIDC serveur, TOTP, WebAuthn, codes de récupération | `@raiton/auth` capacité `federation` | Fournit les flux et la persistance. |
| Fédération vers un fournisseur externe | Raiton (stratégie `oauth2`/`oidc`) | Fournit le vérificateur et la liaison de compte. |
| Consentements, export, suppression, audit | `@raiton/auth` capacité `privacy` | Source de vérité et preuves de conformité. |
| Sessions navigateur, cookie signé, CSRF | Raiton | `@raiton/auth` peut fournir un store adossé à `AuthSession`. |
| Cas d'usage impératifs, autorisation et idempotence | Raiton (`raiton/cqrs`) | `@raiton/auth` déclare une commande/requête par action ; REST, GraphQL et CLI délèguent au même handler. |
| Effets asynchrones (notifications, exports, suppressions, webhooks) | Raiton (`raiton/queues`) | `@raiton/auth` fournit les processeurs et les règles métier ; retry, DLQ et backend mémoire/Redis sont Raiton. |
| Surface GraphQL | Raiton (`raiton/graphql`) | Optionnelle ; les résolveurs délèguent aux mêmes cas d'usage et gardes que REST. |
| Montage du module | Raiton (`@Plugin`, `.plugin.ts`, bridge) | Plugin idempotent, découvrable par scan, bridge ou enregistrement explicite. |
| Choix de persistance | Raiton (`orm` / `RaitonConfig.getOrm()`) | Le CLI et la génération partagent le même ORM, répertoire et token ; le framework ne charge pas l'ORM. |

Le détail des primitives et des règles d'intégration est dans
[`specs/ANNEXE-reference-raiton.md`](./specs/ANNEXE-reference-raiton.md).

---

## Documentation

| Document | Contenu |
|----------|---------|
| [`specs/README.md`](./specs/README.md) | Vision, capacités, modes de tenant, parcours de référence |
| [`specs/ANNEXE-reference-lior.md`](./specs/ANNEXE-reference-lior.md) | Correspondance détaillée avec le socle Lior, invariants conservés, éléments écartés |
| [`specs/ANNEXE-reference-raiton.md`](./specs/ANNEXE-reference-raiton.md) | Briques Raiton 6.15 réutilisées : authentification Passport et `raiton/auth`, principal, sessions, plugins décorés, CLI, contrats, CQRS, files, GraphQL, événements, ORM, cache, scheduler, observabilité, MCP |
| [`specs/001-raiton-auth-foundation/spec.md`](./specs/001-raiton-auth-foundation/spec.md) | Socle, configuration, `orm`, plugin décoré, adaptateur, CQRS, files, intégration `AuthManager`, événements |
| [`specs/002-identity-sessions/spec.md`](./specs/002-identity-sessions/spec.md) | Utilisateurs, credentials, sessions, appareils, sécurité du compte |
| [`specs/003-organizations-multitenancy/spec.md`](./specs/003-organizations-multitenancy/spec.md) | Organisations, multi-tenant, appartenance, invitations, clés API |
| [`specs/004-access-control/spec.md`](./specs/004-access-control/spec.md) | Rôles, permissions, gardes, modules namespacés |
| [`specs/005-preferences-settings/spec.md`](./specs/005-preferences-settings/spec.md) | Préférences et réglages à portée |
| [`specs/006-federation-mfa/spec.md`](./specs/006-federation-mfa/spec.md) | OTP, MFA, WebAuthn, OAuth2/OIDC, fédération |
| [`specs/007-privacy-audit/spec.md`](./specs/007-privacy-audit/spec.md) | Consentements, RGPD, rétention, audit, activité |
| [`specs/008-cli-tooling/spec.md`](./specs/008-cli-tooling/spec.md) | CLI, générateurs, diagnostic, migration, administration, composition `auth`/`queue`/`cqrs`/`graphql` |
| [`specs/ANNEXE-generation-persistance.md`](./specs/ANNEXE-generation-persistance.md) | Modèle canonique, catalogue tables/entités/dépôts et génération granulaire par ORM |
| [`docs/errors.fr.md`](./docs/errors.fr.md) | Catalogue stable des codes d'erreur, statuts HTTP et significations ([version anglaise](./docs/errors.md)) |
| [`.specify/memory/constitution.md`](./.specify/memory/constitution.md) | Principes non négociables et gouvernance |

Chaque fonctionnalité possède également une checklist de qualité dans
`specs/NNN-<nom>/checklists/requirements.md`.

Les documents de spécification dans `specs/` sont actuellement maintenus en
français ; le README et le catalogue d'erreurs sont disponibles en anglais et en
français.

---

## Implémentation livrée

| Domaine | Emplacement |
|---------|-------------|
| Contrats, types, erreurs, configuration | `source/types.ts`, `source/errors.ts`, `source/config.ts` |
| Noyau et adaptateur mémoire | `source/kernel.ts`, `source/adapters/memory.ts` |
| Identité, sessions, PIN, administration | `source/services/identity.ts` |
| Organisations, invitations, clés API | `source/services/organization.ts` |
| RBAC, rôles par défaut, modules namespacés | `source/services/access-control.ts` |
| Préférences, réglages typés et secrets | `source/services/preferences.ts` |
| OTP, TOTP, WebAuthn, OAuth2/OIDC | `source/services/federation.ts` |
| Consentements, RGPD, audit, activité | `source/services/privacy.ts` |
| Événements métier Raiton | `source/events.ts` |
| CQRS (contrats et handlers uniques) | `source/cqrs/` |
| Décorateurs `@Tenant`, `@Can`, `@CanAny`, `@CanAll` | `source/decorators.ts` |
| Vérificateurs `local`, `jwt`, `api-key` | `source/verifiers.ts` |
| Plugin idempotent, health-check, bridge | `source/plugin.ts`, `source/artifacts.ts` |
| REST | `source/controllers/` |
| GraphQL optionnel délégué | `source/graphql/resolvers.ts` |
| Jobs et tâches planifiées | `source/jobs.ts` |
| Modèle canonique et génération ORM | `source/persistence/` |
| CLI `RaitonCommand` / façade `auth` | `source/commands/`, `source/cli/` |
| Binaire autonome `raiton-auth` | `source/bin/` |

### Surface CLI

```bash
bun raiton auth init|add|remove|configure|generate|doctor|migrate|seed
bun raiton auth capabilities list|select
bun raiton auth user|org|invitation|role|session|key|openapi|upgrade
raiton-auth doctor --json
```

Les commandes partagent le même code que la façade Raiton, produisent un seul
document JSON sur `stdout` et utilisent les codes de sortie Raiton `0` à `4`
(extensions `5` opération refusée, `10` erreur interne).

### Tests

```bash
bun test tests
bun run typecheck
```

---

## Modes de déploiement

| Mode | Description |
|------|-------------|
| **Mono-tenant** (défaut) | Un seul espace ; aucune organisation requise. |
| **Multi-tenant obligatoire** | Chaque utilisateur appartient à au moins une organisation ; chaque route scopée résout un tenant vérifié. |
| **Hybride** | Espace personnel implicite + organisations optionnelles. |

Quel que soit le mode, le tenant effectif est résolu côté serveur et les données sont
étanches.

---

## Commandes et intégration Raiton

Les commandes de `@raiton/auth` ne forment pas une CLI parallèle. Elles réutilisent le
modèle public de Raiton :

- chaque commande de premier niveau est une classe étendant `RaitonCommand` ;
- elle est exportée par défaut depuis un fichier `<nom>.command.ts` ;
- elle est découverte par le binaire `raiton` (commandes du projet dans
  `.raiton/cli/commands`, puis packages listés dans `main.console.ts`) ou par le
  harvester `RaitonCommands` du binaire autonome `raiton-auth` ;
- le package expose son entrée CLI via `main.console.ts` / `package.json#raiton.cli` /
  `exports["./cli"]`, avec `defineCli` ;
- un registre de secours (`commands.registry.ts`) couvre le binaire autonome empaqueté ;
- le binaire `raiton-auth` fournit le bootstrapper (configuration Raiton, harvester,
  parsing des arguments) pour les environnements sans projet Raiton ;
- le binaire `raiton` et le dossier `node_modules` du framework ne sont jamais modifiés ;
- la commande native `auth` (`strategies`, `routes`, `check`) est étendue par le package :
  ses sous-commandes (`init`, `doctor`, `user`, …) s'ajoutent sans réenregistrer la racine ;
- `auth doctor` compose `raiton auth check`, `raiton cqrs check`, `raiton queue` et
  `raiton graphql check` lorsqu'ils sont disponibles.

`bun raiton auth ...` est donc supporté nativement par le framework à partir de
`6.15.0-beta.34`, sans bootstrapper dédié. Le projet active le module avec :

```ts
// main.console.ts du projet
import {defineCli} from "raiton/core"

export default defineCli({
  packages: ["@raiton/auth"],
})
```

Les commandes d'application générées par `bun raiton auth generate command` sont écrites
dans `.raiton/cli/commands/` et suivent le même contrat. Voir
[`specs/ANNEXE-reference-raiton.md`](./specs/ANNEXE-reference-raiton.md)
et [`specs/008-cli-tooling/spec.md`](./specs/008-cli-tooling/spec.md#intégration-au-système-de-commandes-raiton)
pour le contrat détaillé.

---

## État par capacité

| Capacité | Code | État |
|----------|------|------|
| `foundation` — socle, configuration, adaptateur, plugin, événements, CQRS, files | 001 | livrée |
| `identity` — identité, credentials, sessions, appareils, sécurité du compte | 002 | livrée |
| `organizations` — organisations, multi-tenant, invitations, clés API | 003 | livrée |
| `access-control` — RBAC, rôles hiérarchiques, permissions, modules | 004 | livrée |
| `preferences` — préférences, réglages typés, secrets, export/import | 005 | livrée |
| `federation` — OTP, TOTP, WebAuthn, OAuth2/OIDC, fédération | 006 | livrée |
| `privacy` — consentements, RGPD, export, suppression, audit, activité | 007 | livrée |
| `008-cli-tooling` — CLI, générateurs, diagnostic, migration, administration | 008 | livrée (outillage, pas un flag runtime) |

Les surfaces optionnelles (CQRS, files, GraphQL) délèguent aux mêmes services et
gardes ; elles ne créent ni second bus, ni second moteur d'authentification.

---

## Principes directeurs

1. **Aucun ORM imposé** — contrat d'adaptateur, adaptateur de test en mémoire.
2. **Sécurité fail-closed** — aucun secret par défaut, aucun refus silencieux.
3. **Multi-tenant optionnel mais étanche** — le mode mono-tenant reste le défaut.
4. **Modularité par capacités** — chaque fonctionnalité s'active indépendamment.
5. **Spécification et tests d'abord** — aucune implémentation sans spec validée.
6. **CLI-first** — installation et administration scriptables.
7. **Vie privée et audit par conception** — consentements, rétention, traçabilité.
8. **Compatibilité maîtrisée** — semver, migrations et guides de rupture.
9. **Intégration native à Raiton** — la couche d'authentification de requête, les
   stratégies, le principal, les sessions cookie et les schémas OpenAPI sont ceux du
   framework ; `@raiton/auth` apporte les règles métier d'identité et d'accès.

Voir la [constitution](./.specify/memory/constitution.md) pour la version normative.

---

## Licence

À définir lors de l'implémentation (MIT recommandée, cohérente avec Raiton).
