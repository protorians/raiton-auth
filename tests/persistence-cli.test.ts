import "reflect-metadata"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import {afterEach, beforeEach, describe, expect, it} from "bun:test"
import {applyPlan, buildPlan, readManifest, generationCatalog, MANIFEST_FILE} from "../source/persistence/generator.ts"
import {AuthCliService} from "../source/cli/service.ts"
import {resolveCapabilities} from "../source/config.ts"

process.env.AUTH_ACCESS_TOKEN_SECRET = "test-access-secret-at-least-32-characters"
process.env.AUTH_MFA_PEPPER = "test-mfa-pepper"
process.env.AUTH_EXPORT_SECRET = "test-export-secret"

let workdir: string

beforeEach(() => {
  workdir = fs.mkdtempSync(path.join(os.tmpdir(), "raiton-auth-"))
  fs.writeFileSync(path.join(workdir, "package.json"), JSON.stringify({name: "fixture", dependencies: {}}))
})

afterEach(() => {
  fs.rmSync(workdir, {recursive: true, force: true})
})

describe("granular persistence generation", () => {
  it("generates exactly the selected capability and artifacts", () => {
    const plan = buildPlan({
      workdir,
      orm: "drizzle",
      dialect: "postgres",
      capabilities: ["002", "003"],
      entities: ["AuthUser"],
      artifacts: ["schema", "model", "repository"],
      mode: "create",
    })
    expect(plan.entities).toEqual(["AuthUser"])
    expect(plan.files.map(file => file.artifact).sort()).toEqual(["model", "repository", "schema"])
    const applied = applyPlan(plan.files[0] ? {
      workdir, orm: "drizzle", dialect: "postgres", capabilities: ["002", "003"], entities: ["AuthUser"], artifacts: ["schema", "model", "repository"], mode: "create",
    } : {} as any, plan)
    expect(applied.applied.length).toBe(3)
    expect(applied.conflicts.length).toBe(0)
    for (const file of plan.files) expect(fs.existsSync(path.join(workdir, file.path))).toBe(true)
    expect(readManifest(workdir).manifest?.entities[0].name).toBe("AuthUser")
  })

  it("never writes an artifact for a disabled capability", () => {
    const plan = buildPlan({
      workdir,
      orm: "drizzle",
      dialect: "postgres",
      capabilities: ["002"],
      mode: "create",
    })
    expect(plan.entities.some(name => name === "AuthOrganization")).toBe(false)
    expect(plan.files.some(file => file.capability === "organizations")).toBe(false)
  })

  it("preserves the extension zone in patch mode and detects drift", () => {
    const options = {
      workdir,
      orm: "drizzle" as const,
      dialect: "postgres" as const,
      capabilities: ["002" as const],
      entities: ["AuthUser"],
      artifacts: ["repository" as const],
      mode: "create" as const,
    }
    const plan = buildPlan(options)
    applyPlan(options, plan)
    const target = path.join(workdir, plan.files[0].path)
    const content = fs.readFileSync(target, "utf-8")
      .replace("// Ajoutez ici vos méthodes, hooks et adaptateurs. Cette zone est conservée.", "// CUSTOM ENRICHMENT")
    fs.writeFileSync(target, content, "utf-8")

    const patch = buildPlan({...options, mode: "patch"})
    const applied = applyPlan({...options, mode: "patch"}, patch)
    expect(applied.applied.length).toBe(1)
    expect(fs.readFileSync(target, "utf-8")).toContain("// CUSTOM ENRICHMENT")

    const tampered = fs.readFileSync(target, "utf-8").replace("findById", "findByIdTampered")
    fs.writeFileSync(target, tampered, "utf-8")
    const drift = buildPlan({...options, mode: "patch"})
    expect(drift.files[0].status).toBe("conflict")
  })

  it("exposes a stable catalog with dependencies and artifacts", () => {
    const catalog = generationCatalog(["identity", "organizations"], "organizations")
    expect(catalog.length).toBe(1)
    expect(catalog[0].capability).toBe("organizations")
    expect(catalog[0].entities.some(entity => entity.name === "AuthMembership")).toBe(true)
    expect(catalog[0].entities.find(entity => entity.name === "AuthMembership")?.dependencies).toContain("AuthUser")
  })

  it("builds a plan for every supported ORM", () => {
    for (const orm of ["prisma", "drizzle", "typeorm", "kysely", "sequelize", "generic"] as const) {
      const plan = buildPlan({
        workdir,
        orm,
        dialect: "postgres",
        capabilities: ["002", "003", "004", "005", "006", "007"],
        entities: ["AuthUser", "AuthSession", "AuthOrganization", "AuthRole", "AuthSetting", "AuthMfaFactor", "AuthAuditEvent"],
        artifacts: ["schema", "model", "repository", "migration"],
        mode: "create",
      })
      expect(plan.files.length).toBeGreaterThan(0)
      expect(plan.files.every(file => file.content.includes("@raiton-auth-generated"))).toBe(true)
      expect(plan.files.every(file => !/password\s*[:=]\s*["'][^"']+["']/.test(file.content))).toBe(true)
    }
  })
})

describe("canonical capability names", () => {
  it("accepts canonical names, historical codes, and aliases", () => {
    expect(resolveCapabilities(["002", "organizations", "rbac"])).toEqual([
      "foundation", "identity", "organizations", "access-control",
    ])
    expect(resolveCapabilities(["identity", "organizations"])).toEqual([
      "foundation", "identity", "organizations",
    ])
  })

  it("asks for a capability instead of guessing when non-interactive", async () => {
    const cli = new AuthCliService(workdir)
    await cli.init({yes: true, capabilities: "identity", orm: "drizzle"})
    const add = await cli.add([])
    expect(add.code).toBe(1)
    expect((add.data as any).code).toBe("CAPABILITY_REQUIRED")
    expect((add.data as any).active).toEqual(["foundation", "identity"])

    const active = await cli.capabilitiesList({active: true})
    expect((active.data as any).capabilities.every((entry: any) => entry.active)).toBe(true)
  })

  it("writes canonical names to the configuration and lists them", async () => {
    const cli = new AuthCliService(workdir)
    await cli.init({yes: true, capabilities: "002,003", orm: "drizzle"})
    const config = JSON.parse(fs.readFileSync(path.join(workdir, "raiton-auth.config.json"), "utf-8"))
    expect(config.capabilities).toEqual(["foundation", "identity", "organizations"])

    const list = await cli.capabilitiesList({json: true})
    expect(list.code).toBe(0)
    const data = list.data as any
    expect(data.active).toEqual(["foundation", "identity", "organizations"])
    expect(data.capabilities.find((entry: any) => entry.id === "organizations").code).toBe("003")
    expect(data.capabilities.find((entry: any) => entry.id === "organizations").active).toBe(true)
    expect(data.capabilities.find((entry: any) => entry.id === "federation").active).toBe(false)
  })
})

describe("CLI commands", () => {
  it("initialises, lists the catalog and generates persistence", async () => {
    const cli = new AuthCliService(workdir)
    const init = await cli.init({yes: true, mode: "single", capabilities: "002,003", orm: "drizzle", dialect: "postgres", withPersistence: true})
    expect(init.code).toBe(0)
    expect(fs.existsSync(path.join(workdir, "raiton-auth.config.json"))).toBe(true)
    expect(fs.existsSync(path.join(workdir, MANIFEST_FILE))).toBe(true)

    const list = await cli.generateList({capability: "003"})
    expect(list.code).toBe(0)
    expect((list.data as any).catalog[0].entities.length).toBeGreaterThan(0)

    const dry = await cli.generatePersistence({dryRun: true, all: true, json: true})
    expect(dry.code).toBe(0)
    expect((dry.data as any).plan.files.length).toBeGreaterThan(0)
  })

  it("detects secrets and produces a CI-safe doctor report", async () => {
    const cli = new AuthCliService(workdir)
    await cli.init({yes: true, capabilities: "002", orm: "drizzle", withPersistence: true})
    const doctor = await cli.doctor({json: true})
    expect([0, 4]).toContain(doctor.code)
    expect((doctor.data as any).checks.some((check: any) => check.name.startsWith("secret:"))).toBe(true)
  })

  it("adds and removes capabilities while preserving data semantics", async () => {
    const cli = new AuthCliService(workdir)
    await cli.init({yes: true, capabilities: "002", orm: "drizzle"})
    const added = await cli.add(["003", "004"])
    expect(added.code).toBe(0)
    const config = await cli.configure("get", "capabilities")
    expect((config.data as any).value).toEqual(["foundation", "identity", "organizations", "access-control"])
    const removed = await cli.remove(["003"])
    expect(removed.code).toBe(2)
  })
})
