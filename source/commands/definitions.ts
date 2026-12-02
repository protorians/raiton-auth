import {RaitonCommand} from "raiton/core"
import type {Command} from "commander"
import {AuthCliService, type CliResult} from "../cli/service.ts"

function emit(result: CliResult, options: Record<string, any> = {}): void {
  if (result.data !== undefined) {
    if (options.json || options.ci) {
      process.stdout.write(JSON.stringify({code: result.code, ...((result.data && typeof result.data === "object") ? result.data as object : {result: result.data})}) + "\n")
    } else if (result.message) {
      process.stdout.write(`${result.message}\n`)
    } else if (typeof result.data === "string") {
      process.stdout.write(`${result.data}\n`)
    } else {
      process.stdout.write(JSON.stringify(result.data, null, 2) + "\n")
    }
  } else if (result.message) {
    if (options.json || options.ci) process.stdout.write(JSON.stringify({code: result.code, message: result.message}) + "\n")
    else process.stdout.write(`${result.message}\n`)
  }
  process.exitCode = result.code
}

export abstract class AuthDomainCommand extends RaitonCommand {
  protected readonly service: AuthCliService

  constructor(cli: Command, workdir: string, appdir = "") {
    super(cli, workdir, appdir)
    this.service = new AuthCliService(workdir)
  }

  protected get authParent(): Command {
    const existing = this.cli.commands.find(command => command.name() === "auth")
    if (existing) return existing
    return this.cli
      .command("auth")
      .description("Identité, organisations et contrôle d'accès (@raiton/auth)")
  }

  protected define(
    parent: Command,
    name: string,
    description: string,
    configure: (command: Command) => void,
  ): Command | null {
    if (parent.commands.some(command => command.name() === name)) return parent.commands.find(command => command.name() === name) ?? null
    const command = parent.command(name).description(description)
    configure(command)
    return command
  }

  protected options(command: any): Record<string, any> {
    // Commander passes `(args..., options, command)`; with no positional
    // argument, `command` here is already the parsed options object.
    if (command && typeof command.opts === "function") return command.opts()
    return command && typeof command === "object" ? command : {}
  }

  protected async done(result: CliResult | Promise<CliResult>, options: Record<string, any> = {}): Promise<void> {
    emit(await result, options)
  }
}

export class InitCommand extends AuthDomainCommand {
  readonly name = "init"
  readonly description = "Initialise @raiton/auth dans une application Raiton"
  readonly version = "0.1.0"

  register(): void {
    const command = this.cli.command(this.name).description(this.description)
    command
      .option("--yes", "Mode non interactif")
      .option("--interactive", "Force la sélection interactive des capacités")
      .option("--mode <mode>", "single, multi ou hybrid")
      .option("--adapter <nom>", "Adaptateur")
      .option("--orm <orm>", "prisma, drizzle, typeorm, kysely, sequelize")
      .option("--dialect <dialect>", "postgres, mysql, sqlite")
      .option("--capabilities <liste>", "Noms canoniques séparés par des virgules (foundation, identity, organizations, access-control, preferences, federation, privacy)")
      .option("--package-manager <nom>", "Gestionnaire de paquets")
      .option("--with-persistence", "Génère la persistance")
      .option("--dry-run", "Aucune écriture")
      .option("--force", "Remplace la configuration existante")
      .option("--json", "Sortie JSON")
      .action((command: Command) => this.done(this.runCommand(this.options(command)), this.options(command)))
  }

  private runCommand(options: Record<string, any>): Promise<CliResult> {
    return this.service.init(options)
  }
}

export class AddCommand extends AuthDomainCommand {
  readonly name = "add"
  readonly description = "Active une ou plusieurs capacités"
  readonly version = "0.1.0"

  register(): void {
    this.cli.command(this.name)
      .description(this.description)
      .argument("[capabilities...]", "Capacités (noms canoniques ou codes historiques)")
      .option("--interactive", "Sélection interactive si aucune capacité n'est fournie")
      .option("--with-persistence", "Génère les artefacts manquants")
      .option("--orm <orm>")
      .option("--dialect <dialect>")
      .option("--dry-run")
      .option("--yes")
      .option("--json")
      .action((capabilities: string[], command: Command) => this.done(this.service.add(capabilities, this.options(command)), this.options(command)))
  }
}

export class RemoveCommand extends AuthDomainCommand {
  readonly name = "remove"
  readonly description = "Désactive une ou plusieurs capacités"
  readonly version = "0.1.0"

  register(): void {
    this.cli.command(this.name)
      .description(this.description)
      .argument("[capabilities...]", "Capacités à retirer")
      .option("--interactive", "Sélection interactive si aucune capacité n'est fournie")
      .option("--dry-run")
      .option("--yes")
      .option("--keep-data", "Conserve les données (défaut)")
      .option("--with-persistence")
      .option("--force")
      .option("--json")
      .action((capabilities: string[], command: Command) => this.done(this.service.remove(capabilities, this.options(command)), this.options(command)))
  }
}

export class ConfigureCommand extends AuthDomainCommand {
  readonly name = "configure"
  readonly description = "Lit, écrit et valide la configuration"
  readonly version = "0.1.0"

  register(): void {
    const command = this.cli.command(this.name).description(this.description)
    this.define(command, "get", "Lire une clé", (child) => {
      child.argument("[key]").option("--json").action((key: string, cmd: Command) =>
        this.done(this.service.configure("get", key, undefined, this.options(cmd)), this.options(cmd)))
    })
    this.define(command, "set", "Écrire une clé", (child) => {
      child.argument("<key>").argument("<value>").option("--json").action((key: string, value: string, cmd: Command) =>
        this.done(this.service.configure("set", key, value, this.options(cmd)), this.options(cmd)))
    })
    this.define(command, "list", "Lister la configuration", (child) => {
      child.option("--json").action((cmd: Command) =>
        this.done(this.service.configure("list", undefined, undefined, this.options(cmd)), this.options(cmd)))
    })
    this.define(command, "validate", "Valider la configuration", (child) => {
      child.option("--json").action((cmd: Command) =>
        this.done(this.service.configure("validate", undefined, undefined, this.options(cmd)), this.options(cmd)))
    })
    command.action((cmd: Command) => this.done(this.service.configure("list", undefined, undefined, this.options(cmd)), this.options(cmd)))
  }
}

export class GenerateCommand extends AuthDomainCommand {
  readonly name = "generate"
  readonly description = "Génère adaptateurs, persistance, stratégies et squelettes"
  readonly version = "0.1.0"

  register(): void {
    const command = this.cli.command(this.name).description(this.description)
    this.define(command, "list", "Catalogue générable", (child) => {
      child.option("--capability <id>").option("--json").action((cmd: Command) =>
        this.done(this.service.generateList(this.options(cmd)), this.options(cmd)))
    })
    this.define(command, "persistence", "Génération granulaire de persistance", (child) => {
      child
        .option("--all")
        .option("--capability <id...>")
        .option("--entity <nom...>")
        .option("--artifact <liste...>")
        .option("--exclude <liste...>")
        .option("--orm <orm>")
        .option("--dialect <dialect>")
        .option("--out <dir>")
        .option("--mode <mode>")
        .option("--with-migration")
        .option("--dry-run")
        .option("--json")
        .option("--yes")
        .action((cmd: Command) => this.done(this.service.generatePersistence(this.options(cmd)), this.options(cmd)))
    })
    const artifacts = [
      "adapter", "schema", "model", "entity", "repository", "mapper", "factory",
      "migration", "controller", "policy", "strategy", "verifier", "plugin",
      "command", "event", "subscriber", "resource", "dto",
    ]
    for (const artifact of artifacts) {
      this.define(command, artifact, `Génère ${artifact}`, (child) => {
        child.argument("<nom>")
          .option("--capability <id>")
          .option("--orm <orm>")
          .option("--dialect <dialect>")
          .option("--mode <mode>")
          .option("--force")
          .option("--dry-run")
          .option("--json")
          .action((name: string, cmd: Command) => {
            const options = this.options(cmd)
            const kind = artifact
            this.done(this.service.generateArtifact(kind, name, options), options)
          })
      })
    }
    for (const orm of ["prisma", "drizzle", "typeorm", "kysely", "sequelize"]) {
      this.define(command, `orm:${orm}`, `Kit ORM ${orm}`, (child) => {
        child.argument("[directory]").option("--dry-run").option("--json").action((directory: string, cmd: Command) => {
          const options: Record<string, any> = {...this.options(cmd), orm, artifact: "adapter"}
          if (directory) options.out = directory
          this.done(this.service.generatePersistence(options), options)
        })
      })
    }
    command.action((cmd: Command) => this.done(this.service.generateList(this.options(cmd)), this.options(cmd)))
  }
}

export class DoctorCommand extends AuthDomainCommand {
  readonly name = "doctor"
  readonly description = "Diagnostique l'installation @raiton/auth"
  readonly version = "0.1.0"

  register(): void {
    this.cli.command(this.name)
      .description(this.description)
      .option("--json", "Sortie JSON")
      .option("--ci", "Sortie lisible par la CI")
      .option("--fix", "Corrige les problèmes réparables")
      .action((cmd: Command) => this.done(this.service.doctor(this.options(cmd)), this.options(cmd)))
  }
}

export class MigrateCommand extends AuthDomainCommand {
  readonly name = "migrate"
  readonly description = "Planifie et applique les migrations"
  readonly version = "0.1.0"

  register(): void {
    const command = this.cli.command(this.name).description(this.description)
    for (const action of ["status", "plan", "apply"]) {
      this.define(command, action, `${action} les migrations`, (child) => {
        child.option("--dry-run").option("--to <version>").option("--yes").option("--force").option("--json")
          .action((cmd: Command) => this.done(this.service.migrate(action, this.options(cmd)), this.options(cmd)))
      })
    }
    command.option("--dry-run").option("--json").action((cmd: Command) =>
      this.done(this.service.migrate("status", this.options(cmd)), this.options(cmd)))
  }
}

export class SeedCommand extends AuthDomainCommand {
  readonly name = "seed"
  readonly description = "Amorce rôles, permissions, racine et administrateur"
  readonly version = "0.1.0"

  register(): void {
    this.cli.command(this.name)
      .description(this.description)
      .option("--roles", "Amorce les rôles")
      .option("--permissions", "Amorce les permissions")
      .option("--root-organization", "Amorce l'organisation racine")
      .option("--admin <email>", "Administrateur initial")
      .option("--yes")
      .option("--force")
      .option("--json")
      .action((cmd: Command) => this.done(this.service.seed(this.options(cmd)), this.options(cmd)))
  }
}

export class UserCommand extends AuthDomainCommand {
  readonly name = "user"
  readonly description = "Administration des utilisateurs"
  readonly version = "0.1.0"

  register(): void {
    const command = this.cli.command(this.name).description(this.description)
    const defs: Array<[string, string, (child: Command) => void]> = [
      ["create", "Créer un utilisateur", child => child.option("--email <email>").option("--username <username>").option("--phone <phone>").option("--password <password>").option("--status <status>").option("--tenant <id>").option("--no-temporary-password").option("--json").action((cmd: Command) => this.done(this.service.user("create", [], this.options(cmd)), this.options(cmd)))],
      ["list", "Lister les utilisateurs", child => child.option("--search <q>").option("--status <status>").option("--tenant <id>").option("--limit <n>").option("--offset <n>").option("--json").action((cmd: Command) => this.done(this.service.user("list", [], this.options(cmd)), this.options(cmd)))],
      ["show", "Afficher un utilisateur", child => child.argument("<id>").option("--json").action((id: string, cmd: Command) => this.done(this.service.user("show", [id], this.options(cmd)), this.options(cmd)))],
      ["update", "Mettre à jour un utilisateur", child => child.argument("<id>").option("--email <email>").option("--username <username>").option("--phone <phone>").option("--profile <json>").option("--json").action((id: string, cmd: Command) => this.done(this.service.user("update", [id], this.options(cmd)), this.options(cmd)))],
      ["disable", "Désactiver un utilisateur", child => child.argument("<id>").option("--json").action((id: string, cmd: Command) => this.done(this.service.user("disable", [id], this.options(cmd)), this.options(cmd)))],
      ["enable", "Réactiver un utilisateur", child => child.argument("<id>").option("--json").action((id: string, cmd: Command) => this.done(this.service.user("enable", [id], this.options(cmd)), this.options(cmd)))],
      ["delete", "Supprimer logiquement un utilisateur", child => child.argument("<id>").option("--yes").option("--force").option("--json").action((id: string, cmd: Command) => this.done(this.service.user("delete", [id], this.options(cmd)), this.options(cmd)))],
      ["reset-password", "Réinitialiser le mot de passe", child => child.argument("<id>").option("--json").action((id: string, cmd: Command) => this.done(this.service.user("reset-password", [id], this.options(cmd)), this.options(cmd)))],
      ["revoke-sessions", "Révoquer toutes les sessions", child => child.argument("<id>").option("--json").action((id: string, cmd: Command) => this.done(this.service.user("revoke-sessions", [id], this.options(cmd)), this.options(cmd)))],
    ]
    for (const [name, description, configure] of defs) this.define(command, name, description, configure)
  }
}

export class OrganizationCommand extends AuthDomainCommand {
  readonly name = "org"
  readonly description = "Administration des organisations"
  readonly version = "0.1.0"

  register(): void {
    const command = this.cli.command(this.name).description(this.description)
    const defs: Array<[string, string, (child: Command) => void]> = [
      ["create", "Créer une organisation", child => child.argument("<name>").option("--code <code>").option("--country <country>").option("--json").action((name: string, cmd: Command) => this.done(this.service.org("create", [name], this.options(cmd)), this.options(cmd)))],
      ["list", "Lister les organisations", child => child.option("--user <id>").option("--json").action((cmd: Command) => this.done(this.service.org("list", [], this.options(cmd)), this.options(cmd)))],
      ["show", "Afficher une organisation", child => child.argument("<id>").option("--json").action((id: string, cmd: Command) => this.done(this.service.org("show", [id], this.options(cmd)), this.options(cmd)))],
      ["update", "Mettre à jour une organisation", child => child.argument("<id>").option("--name <name>").option("--description <text>").option("--code <code>").option("--country <country>").option("--json").action((id: string, cmd: Command) => this.done(this.service.org("update", [id], this.options(cmd)), this.options(cmd)))],
      ["delete", "Supprimer logiquement", child => child.argument("<id>").option("--owner <id>").option("--yes").option("--force").option("--json").action((id: string, cmd: Command) => this.done(this.service.org("delete", [id], this.options(cmd)), this.options(cmd)))],
      ["add-member", "Ajouter un membre", child => child.argument("<organizationId>").argument("<userId>").option("--role <id>").option("--json").action((organizationId: string, userId: string, cmd: Command) => this.done(this.service.org("add-member", [organizationId, userId], this.options(cmd)), this.options(cmd)))],
      ["remove-member", "Retirer un membre", child => child.argument("<organizationId>").argument("<userId>").option("--json").action((organizationId: string, userId: string, cmd: Command) => this.done(this.service.org("remove-member", [organizationId, userId], this.options(cmd)), this.options(cmd)))],
      ["transfer-owner", "Transférer la propriété", child => child.argument("<organizationId>").argument("<userId>").option("--json").action((organizationId: string, userId: string, cmd: Command) => this.done(this.service.org("transfer-owner", [organizationId, userId], this.options(cmd)), this.options(cmd)))],
    ]
    for (const [name, description, configure] of defs) this.define(command, name, description, configure)
  }
}

export class InvitationCommand extends AuthDomainCommand {
  readonly name = "invitation"
  readonly description = "Gestion des invitations"
  readonly version = "0.1.0"

  register(): void {
    const command = this.cli.command(this.name).description(this.description)
    const defs: Array<[string, string, (child: Command) => void]> = [
      ["create", "Créer une invitation", child => child.option("--organization <id>").option("--target <email>").option("--role <id>").option("--json").action((cmd: Command) => this.done(this.service.invitation("create", [], this.options(cmd)), this.options(cmd)))],
      ["list", "Lister les invitations", child => child.option("--organization <id>").option("--json").action((cmd: Command) => this.done(this.service.invitation("list", [], this.options(cmd)), this.options(cmd)))],
      ["revoke", "Révoquer une invitation", child => child.option("--organization <id>").argument("<id>").option("--json").action((id: string, cmd: Command) => this.done(this.service.invitation("revoke", [id], this.options(cmd)), this.options(cmd)))],
      ["accept", "Accepter une invitation", child => child.option("--user <id>").argument("<token>").option("--json").action((token: string, cmd: Command) => this.done(this.service.invitation("accept", [token], this.options(cmd)), this.options(cmd)))],
    ]
    for (const [name, description, configure] of defs) this.define(command, name, description, configure)
  }
}

export class RoleCommand extends AuthDomainCommand {
  readonly name = "role"
  readonly description = "Administration des rôles"
  readonly version = "0.1.0"

  register(): void {
    const command = this.cli.command(this.name).description(this.description)
    const defs: Array<[string, string, (child: Command) => void]> = [
      ["list", "Lister les rôles", child => child.option("--organization <id>").option("--json").action((cmd: Command) => this.done(this.service.role("list", [], this.options(cmd)), this.options(cmd)))],
      ["show", "Afficher un rôle", child => child.argument("<roleId>").option("--organization <id>").option("--json").action((roleId: string, cmd: Command) => this.done(this.service.role("show", [roleId], this.options(cmd)), this.options(cmd)))],
      ["create", "Créer un rôle", child => child.argument("<name>").option("--organization <id>").option("--level <n>").option("--color <color>").option("--permissions <json>").option("--json").action((name: string, cmd: Command) => this.done(this.service.role("create", [name], this.options(cmd)), this.options(cmd)))],
      ["update", "Mettre à jour un rôle", child => child.argument("<roleId>").option("--organization <id>").option("--name <name>").option("--level <n>").option("--color <color>").option("--permissions <json>").option("--json").action((roleId: string, cmd: Command) => this.done(this.service.role("update", [roleId], this.options(cmd)), this.options(cmd)))],
      ["delete", "Supprimer un rôle", child => child.argument("<roleId>").option("--organization <id>").option("--json").action((roleId: string, cmd: Command) => this.done(this.service.role("delete", [roleId], this.options(cmd)), this.options(cmd)))],
      ["assign", "Assigner un rôle", child => child.argument("<roleId>").option("--organization <id>").option("--user <id>").option("--json").action((roleId: string, cmd: Command) => this.done(this.service.role("assign", [roleId], this.options(cmd)), this.options(cmd)))],
      ["unassign", "Retirer un rôle", child => child.argument("<roleId>").option("--organization <id>").option("--user <id>").option("--json").action((roleId: string, cmd: Command) => this.done(this.service.role("unassign", [roleId], this.options(cmd)), this.options(cmd)))],
    ]
    for (const [name, description, configure] of defs) this.define(command, name, description, configure)
  }
}

export class SessionCommand extends AuthDomainCommand {
  readonly name = "session"
  readonly description = "Administration des sessions"
  readonly version = "0.1.0"

  register(): void {
    const command = this.cli.command(this.name).description(this.description)
    const defs: Array<[string, string, (child: Command) => void]> = [
      ["list", "Lister les sessions", child => child.option("--user <id>").option("--json").action((cmd: Command) => this.done(this.service.session("list", [], this.options(cmd)), this.options(cmd)))],
      ["revoke", "Révoquer une session", child => child.argument("<sessionId>").option("--user <id>").option("--json").action((sessionId: string, cmd: Command) => this.done(this.service.session("revoke", [sessionId], this.options(cmd)), this.options(cmd)))],
      ["revoke-all", "Révoquer toutes les sessions", child => child.option("--user <id>").option("--json").action((cmd: Command) => this.done(this.service.session("revoke-all", [], this.options(cmd)), this.options(cmd)))],
    ]
    for (const [name, description, configure] of defs) this.define(command, name, description, configure)
  }
}

export class ApiKeyCommand extends AuthDomainCommand {
  readonly name = "key"
  readonly description = "Administration des clés API"
  readonly version = "0.1.0"

  register(): void {
    const command = this.cli.command(this.name).description(this.description)
    const defs: Array<[string, string, (child: Command) => void]> = [
      ["create", "Créer une clé API", child => child.option("--organization <id>").option("--name <name>").option("--expires <date>").option("--type <type>").option("--json").action((cmd: Command) => this.done(this.service.key("create", [], this.options(cmd)), this.options(cmd)))],
      ["list", "Lister les clés API", child => child.option("--organization <id>").option("--json").action((cmd: Command) => this.done(this.service.key("list", [], this.options(cmd)), this.options(cmd)))],
      ["revoke", "Révoquer une clé API", child => child.argument("<id>").option("--organization <id>").option("--json").action((id: string, cmd: Command) => this.done(this.service.key("revoke", [id], this.options(cmd)), this.options(cmd)))],
      ["rotate", "Faire tourner une clé API", child => child.argument("<id>").option("--organization <id>").option("--json").action((id: string, cmd: Command) => this.done(this.service.key("rotate", [id], this.options(cmd)), this.options(cmd)))],
    ]
    for (const [name, description, configure] of defs) this.define(command, name, description, configure)
  }
}

export class OpenApiCommand extends AuthDomainCommand {
  readonly name = "openapi"
  readonly description = "Génère le document OpenAPI des capacités actives"
  readonly version = "0.1.0"

  register(): void {
    this.cli.command(this.name)
      .description(this.description)
      .option("--output <file>")
      .option("--dry-run")
      .option("--json")
      .action((cmd: Command) => this.done(this.service.openapi(this.options(cmd)), this.options(cmd)))
  }
}

export class CapabilitiesCommand extends AuthDomainCommand {
  readonly name = "capabilities"
  readonly description = "Liste les capacités et permet de les sélectionner"
  readonly version = "0.1.0"

  register(): void {
    const command = this.cli.command(this.name)
      .alias("capability")
      .description(this.description)
    this.define(command, "list", "Liste les capacités canoniques", (child) => {
      child
        .option("--active", "Affiche uniquement les capacités actives")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.capabilitiesList(this.options(cmd)), this.options(cmd)))
    })
    this.define(command, "select", "Sélection interactive des capacités", (child) => {
      child
        .option("--apply", "Écrit la sélection dans raiton-auth.config.json")
        .option("--interactive", "Force la sélection interactive")
        .option("--json", "Sortie JSON")
        .action((cmd: Command) => this.done(this.service.capabilitiesSelect(this.options(cmd)), this.options(cmd)))
    })
    command.action((cmd: Command) => this.done(this.service.capabilitiesList(this.options(cmd)), this.options(cmd)))
  }
}

export class UpgradeCommand extends AuthDomainCommand {
  readonly name = "upgrade"
  readonly description = "Compare la version installée et propose les étapes"
  readonly version = "0.1.0"

  register(): void {
    this.cli.command(this.name)
      .description(this.description)
      .option("--check")
      .option("--apply")
      .option("--dry-run")
      .option("--to <version>")
      .option("--json")
      .action((cmd: Command) => this.done(this.service.upgrade(this.options(cmd)), this.options(cmd)))
  }
}

const DOMAIN_COMMANDS = [
  InitCommand, AddCommand, RemoveCommand, ConfigureCommand, GenerateCommand,
  DoctorCommand, MigrateCommand, SeedCommand, UserCommand, OrganizationCommand,
  InvitationCommand, RoleCommand, SessionCommand, ApiKeyCommand, OpenApiCommand,
  CapabilitiesCommand, UpgradeCommand,
]

/**
 * Package CLI facade. When loaded by the `raiton` binary the native `auth`
 * command already exists (`strategies`, `routes`, `check`): the facade extends
 * it instead of registering a second root.
 */
export default class AuthCommand extends AuthDomainCommand {
  readonly name = "auth"
  readonly description = "Identité, organisations et contrôle d'accès (@raiton/auth)"
  readonly version = "0.1.0"

  register(): void {
    const auth = this.authParent
    for (const CommandClass of DOMAIN_COMMANDS) {
      const command = new CommandClass(auth, this.workdir, this.appdir)
      command.register()
    }
  }
}

export {AuthCommand}
