import "reflect-metadata"
import {beforeEach, describe, expect, it} from "bun:test"
import {kernel} from "./helpers.ts"
import type {AuthKernel} from "../source/kernel.ts"

describe("organizations, tenant isolation and API keys", () => {
  let auth: AuthKernel

  beforeEach(() => {
    auth = kernel()
  })

  it("creates a root organization idempotently and a personal organization on sign-up", async () => {
    const first = await auth.identity.signUp({email: "owner@example.com", password: "Password1"})
    const second = await auth.identity.signUp({email: "member@example.com", password: "Password1"})
    const roots = (await auth.adapter.organizations.findMany()).filter(org => !org.parentId)
    expect(roots.length).toBe(1)
    const organizations = await auth.organizations.listForUser(first.id)
    expect(organizations.length).toBeGreaterThanOrEqual(1)
    expect(organizations[0].isFounder).toBe(true)
    expect((await auth.organizations.listForUser(second.id)).every(org => org.id !== organizations[0].id)).toBe(true)
  })

  it("invites a user, accepts the invitation and prevents cross-tenant access", async () => {
    const owner = await auth.identity.signUp({email: "inviter@example.com", password: "Password1"})
    const guest = await auth.identity.signUp({email: "guest@example.com", password: "Password1"})
    const organization = (await auth.organizations.listForUser(owner.id))[0]
    const invitation = await auth.organizations.invite(owner.id, organization.id, "guest@example.com")
    await auth.organizations.acceptInvitation(guest.id, invitation.token)
    const members = await auth.organizations.listMembers(organization.id)
    expect(members.items.some(member => member.userId === guest.id)).toBe(true)

    const guestOrganization = (await auth.organizations.listForUser(guest.id)).find(org => org.id !== organization.id)
    const view = await auth.organizations.current(guest.id, organization.id)
    expect(view.id).toBe(organization.id)
    if (guestOrganization) {
      await expect(auth.organizations.current(owner.id, guestOrganization.id)).rejects.toMatchObject({
        code: "AUTH_TENANT_FORBIDDEN",
      })
    }
  })

  it("switches to the last selected organization and restores it", async () => {
    const user = await auth.identity.signUp({email: "switch@example.com", password: "Password1"})
    const second = await auth.organizations.create(user.id, {name: "Second"})
    const view = await auth.organizations.switchOrganization(user.id, second.id)
    expect(view.id).toBe(second.id)
    const stored = await auth.adapter.users.findById(user.id)
    expect(stored?.lastOrganizationId).toBe(second.id)
  })

  it("resolves an explicit, audited GROUP scope for a root member", async () => {
    const group = kernel({tenant: {allowGroupAccess: true}})
    const rootUser = await group.identity.signUp({email: "group-root@example.com", password: "Password1"})
    const childUser = await group.identity.signUp({email: "group-child@example.com", password: "Password1"})
    const child = (await group.organizations.listForUser(childUser.id)).find(org => org.parentId)!
    const access = await group.organizations.resolveAccess(rootUser.id, child.id)
    expect(access.scope).toBe("GROUP")
    expect(access.organization.id).toBe(child.id)
    const audit = await group.privacy.auditEvents({actorId: rootUser.id, type: "auth.tenant.group-access"})
    expect(audit.items.length).toBe(1)
  })

  it("returns an API key secret once and resolves its tenant", async () => {
    const user = await auth.identity.signUp({email: "key@example.com", password: "Password1"})
    const organization = (await auth.organizations.listForUser(user.id))[0]
    const created = await auth.organizations.createApiKey(user.id, organization.id, "CI")
    const keys = await auth.organizations.listApiKeys(organization.id)
    expect(keys[0]).not.toHaveProperty("secretHash")
    const principal = await auth.identity.verifyApiKey(created.secret)
    expect(principal.attributes?.organizationId).toBe(organization.id)

    await auth.organizations.revokeApiKey(user.id, organization.id, created.apiKey.id)
    await expect(auth.identity.verifyApiKey(created.secret)).rejects.toMatchObject({code: "AUTH_API_KEY_INVALID"})
  })
})

describe("access control", () => {
  let auth: AuthKernel

  beforeEach(() => {
    auth = kernel()
  })

  it("unions the permissions of multiple roles and removes them on revocation", async () => {
    const user = await auth.identity.signUp({email: "rbac@example.com", password: "Password1"})
    const organization = (await auth.organizations.listForUser(user.id))[0]
    const first = await auth.accessControl.createRole(user.id, organization.id, {
      name: "Reader",
      level: 21,
      permissions: [{domain: "report", actions: ["read"]}],
    })
    const second = await auth.accessControl.createRole(user.id, organization.id, {
      name: "Writer",
      level: 22,
      permissions: [{domain: "report", actions: ["update"]}],
    })
    await auth.accessControl.assignRole(user.id, first.id, organization.id)
    await auth.accessControl.assignRole(user.id, second.id, organization.id)
    expect(await auth.accessControl.hasPermission(user.id, organization.id, "report", "read")).toBe(true)
    expect(await auth.accessControl.hasPermission(user.id, organization.id, "report", "update")).toBe(true)
    await auth.accessControl.revokeRole(user.id, first.id, organization.id)
    expect(await auth.accessControl.hasPermission(user.id, organization.id, "report", "read")).toBe(false)
    expect(await auth.accessControl.hasPermission(user.id, organization.id, "report", "update")).toBe(true)
  })

  it("bypasses permissions only by level 99.99, not by the Root name", async () => {
    const user = await auth.identity.signUp({email: "root@example.com", password: "Password1"})
    const organization = (await auth.organizations.listForUser(user.id))[0]
    const fakeRoot = await auth.accessControl.createRole(user.id, organization.id, {
      name: "FakeRoot",
      level: 50,
      permissions: [],
    })
    await auth.accessControl.assignRole(user.id, fakeRoot.id, organization.id)
    expect(await auth.accessControl.hasPermission(user.id, organization.id, "unknown", "read")).toBe(false)

    const realRoot = await auth.accessControl.createRole(user.id, organization.id, {
      name: "UltraRoot",
      level: 99.99,
      permissions: [],
    })
    await auth.accessControl.assignRole(user.id, realRoot.id, organization.id)
    expect(await auth.accessControl.hasPermission(user.id, organization.id, "unknown", "read")).toBe(true)
  })

  it("fails closed for namespaced module permissions until the module is active", async () => {
    const user = await auth.identity.signUp({email: "module@example.com", password: "Password1"})
    const organization = (await auth.organizations.listForUser(user.id))[0]
    const role = await auth.accessControl.createRole(user.id, organization.id, {
      name: "Blogger",
      level: 25,
      permissions: [{domain: "BLOGGING:Post", actions: ["create"]}],
    })
    await auth.accessControl.assignRole(user.id, role.id, organization.id)
    expect(await auth.accessControl.hasPermission(user.id, organization.id, "BLOGGING:Post", "create")).toBe(false)
    await auth.accessControl.registerModule({name: "BLOGGING", domains: ["Post"], active: true})
    expect(await auth.accessControl.hasPermission(user.id, organization.id, "BLOGGING:Post", "create")).toBe(true)
  })
})
