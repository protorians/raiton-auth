import {Authenticate, CurrentUser} from "raiton/auth"
import {Body, Controllable, Delete, Get, Hookable, Param, Patch, Post, Req} from "raiton/framework"
import {Input} from "raiton/contracts"
import type {AuthPrincipal} from "raiton/types"
import type {BusinessAuthContext} from "../types.ts"
import {AuthRuntime} from "../kernel.ts"
import {AuthContext, Can, Tenant} from "../decorators.ts"
import {requestContext, run, unauthorized} from "../http/helpers.ts"
import {CORE_DOMAINS} from "../services/access-control.ts"
import {RoleBody, RolePatchBody, View} from "../http/contracts.ts"

function auth() {
  return AuthRuntime.require()
}

@Hookable()
@Controllable("/access-control")
@Authenticate("jwt")
export class AccessControlController {
  @Get("/roles")
  @Tenant()
  @Can("role", "read")
  list(@AuthContext() context: BusinessAuthContext | null) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      return auth().accessControl.listRoles(context!.tenant!.id)
    })
  }

  @Get("/roles/default")
  defaultRoles() {
    return run(() => auth().accessControl.defaultRoles())
  }

  @Post("/roles")
  @Tenant()
  @Can("role", "create")
  @Input(RoleBody)
  createRole(
    @AuthContext() context: BusinessAuthContext | null,
    @Body() body: any,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      return auth().accessControl.createRole(context!.user.id, context!.tenant!.id, body, requestContext(req))
    })
  }

  @Get("/roles/:id")
  @Tenant()
  @Can("role", "read")
  async role(@AuthContext() context: BusinessAuthContext | null, @Param("id") id: string) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      const roles = await auth().accessControl.listRoles(context!.tenant!.id)
      return roles.find(role => role.id === id) ?? null
    })
  }

  @Patch("/roles/:id")
  @Tenant()
  @Can("role", "update")
  @Input(RolePatchBody)
  updateRole(
    @AuthContext() context: BusinessAuthContext | null,
    @Param("id") id: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      return auth().accessControl.updateRole(context!.user.id, context!.tenant!.id, id, body, requestContext(req))
    })
  }

  @Delete("/roles/:id")
  @Tenant()
  @Can("role", "delete")
  deleteRole(
    @AuthContext() context: BusinessAuthContext | null,
    @Param("id") id: string,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      await auth().accessControl.deleteRole(context!.user.id, context!.tenant!.id, id, requestContext(req))
      return {success: true}
    })
  }

  @Post("/roles/:id/assign")
  @Tenant()
  @Can("role", "update")
  assign(
    @AuthContext() context: BusinessAuthContext | null,
    @Param("id") roleId: string,
    @Body() body: {userId: string},
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      return auth().accessControl.assignRole(body.userId, roleId, context!.tenant!.id, {
        ...requestContext(req),
        actorId: context!.user.id,
      })
    })
  }

  @Delete("/roles/:id/assign/:userId")
  @Tenant()
  @Can("role", "update")
  unassign(
    @AuthContext() context: BusinessAuthContext | null,
    @Param("id") roleId: string,
    @Param("userId") userId: string,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      await auth().accessControl.revokeRole(userId, roleId, context!.tenant!.id, {
        ...requestContext(req),
        actorId: context!.user.id,
      })
      return {success: true}
    })
  }

  @Get("/me/permissions")
  @Tenant({optional: true})
  async mine(@CurrentUser() principal: AuthPrincipal | null, @AuthContext() context: BusinessAuthContext | null) {
    if (!principal) unauthorized()
    return run(() => auth().accessControl.effectivePermissions(principal!.id, context?.tenant?.id ?? null))
  }

  @Get("/domains")
  @Tenant()
  @Can("role", "read")
  domains() {
    return run(async () => CORE_DOMAINS.map(domain => ({name: domain, actions: ["create", "read", "update", "delete"]})))
  }

  @Get("/modules/hierarchy")
  @Tenant()
  @Can("role", "read")
  hierarchy() {
    return run(() => auth().accessControl.moduleHierarchy())
  }

  @Get("/roles/compare")
  @Tenant()
  @Can("role", "read")
  compare(@Req() req: any) {
    return run(async () => {
      const roleA = String(req?.query?.roleA ?? req?.query?.a ?? "")
      const roleB = String(req?.query?.roleB ?? req?.query?.b ?? "")
      return auth().accessControl.compareRoles(roleA, roleB)
    })
  }

  @Post("/modules")
  @Tenant()
  @Can("role", "update")
  registerModule(@Body() body: any) {
    return run(() => auth().accessControl.registerModule(body))
  }
}
