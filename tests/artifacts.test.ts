import "reflect-metadata"
import {describe, expect, it} from "bun:test"
import fs from "node:fs"
import path from "node:path"
import {resolveArtifacts} from "raiton/core"
import * as artifacts from "../source/artifacts.ts"

const packageRoot = path.join(import.meta.dir, "..")

describe("artifact bridge", () => {
  it("declares the artifact bridge entry point", () => {
    const packageJson = JSON.parse(fs.readFileSync(path.join(packageRoot, "package.json"), "utf-8"))
    expect(packageJson.raiton?.artifacts).toBe("./source/artifacts.ts")
    expect(fs.existsSync(path.join(packageRoot, "source/artifacts.ts"))).toBe(true)
  })

  it("exposes the plugin, health and mountable artifacts", () => {
    expect(artifacts.AuthPlugin).toBeDefined()
    expect(typeof artifacts.authHealth).toBe("function")
    expect(artifacts.AuthController).toBeDefined()
    expect(artifacts.AdminUserController).toBeDefined()
    expect(artifacts.AuthMaintenanceScheduler).toBeDefined()
    expect(artifacts.AUTH_EVENTS).toBeDefined()
  })

  it("is mountable by the Raiton bridge classifier", () => {
    const resolved = resolveArtifacts(artifacts)
    expect(resolved.find(artifact => artifact.name === "AuthPlugin")?.kind).toBe("plugin")
    expect(resolved.find(artifact => artifact.name === "AuthController")?.kind).toBe("controller")
    expect(resolved.find(artifact => artifact.name === "AuthMaintenanceScheduler")?.kind).toBe("scheduler")
  })
})
