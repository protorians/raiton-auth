import {Authenticate, CurrentUser} from "raiton/auth"
import {Body, Controllable, Delete, Get, Hookable, Param, Patch, Post, Req} from "raiton/framework"
import {Input} from "raiton/contracts"
import type {AuthPrincipal} from "raiton/types"
import type {BusinessAuthContext} from "../types.ts"
import {AuthRuntime} from "../kernel.ts"
import {AuthContext, Can, Tenant} from "../decorators.ts"
import {requestContext, run, unauthorized} from "../http/helpers.ts"
import {ProfileBody, View} from "../http/contracts.ts"

function auth() {
  return AuthRuntime.require()
}

@Hookable()
@Controllable("/users")
@Authenticate("jwt")
export class AdminUserController {
  @Get()
  @Tenant()
  @Can("user", "read")
  list(@AuthContext() context: BusinessAuthContext | null, @Req() req: any) {
    return run(() => auth().identity.adminListUsers({
      search: req?.query?.search,
      status: req?.query?.status,
      tenantId: context?.tenant?.id ?? null,
      limit: req?.query?.limit ? Number(req.query.limit) : undefined,
      offset: req?.query?.offset ? Number(req.query.offset) : undefined,
    }))
  }

  @Post()
  @Tenant()
  @Can("user", "create")
  create(@AuthContext() context: BusinessAuthContext | null, @Body() body: any, @Req() req: any) {
    return run(() => auth().identity.adminCreateUser({
      email: body.email,
      username: body.username,
      phone: body.phone,
      password: body.password ?? "",
      temporaryPassword: body.temporaryPassword !== false,
      status: body.status ?? "active",
      tenantId: context?.tenant?.id ?? undefined,
    }, {...requestContext(req), actorId: context!.user.id}))
  }

  @Get("/me")
  me(@CurrentUser() principal: AuthPrincipal | null) {
    return run(() => {
      if (!principal?.id) unauthorized()
      return auth().identity.getProfile(principal!.id)
    })
  }

  @Patch("/me")
  @Input(ProfileBody)
  updateMe(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any) {
    return run(() => {
      if (!principal?.id) unauthorized()
      return auth().identity.updateProfile(principal!.id, body)
    })
  }

  @Get("/:id")
  @Tenant()
  @Can("user", "read")
  show(@Param("id") id: string) {
    return run(() => auth().identity.getProfile(id))
  }

  @Patch("/:id")
  @Tenant()
  @Can("user", "update")
  @Input(ProfileBody)
  update(@Param("id") id: string, @Body() body: any) {
    return run(() => auth().identity.updateProfile(id, body))
  }

  @Delete("/:id")
  @Tenant()
  @Can("user", "delete")
  remove(@AuthContext() context: BusinessAuthContext | null, @Param("id") id: string, @Req() req: any) {
    return run(async () => {
      if (!context) unauthorized()
      await auth().identity.adminDeleteUser(id, {...requestContext(req), actorId: context.user.id})
      return {success: true}
    })
  }

  @Post("/:id/disable")
  @Tenant()
  @Can("user", "update")
  disable(@AuthContext() context: BusinessAuthContext | null, @Param("id") id: string, @Req() req: any) {
    return run(() => auth().identity.adminSetStatus(id, "inactive", {
      ...requestContext(req),
      actorId: context?.user.id,
    }))
  }

  @Post("/:id/enable")
  @Tenant()
  @Can("user", "update")
  enable(@AuthContext() context: BusinessAuthContext | null, @Param("id") id: string, @Req() req: any) {
    return run(() => auth().identity.adminSetStatus(id, "active", {
      ...requestContext(req),
      actorId: context?.user.id,
    }))
  }

  @Post("/:id/reset-password")
  @Tenant()
  @Can("user", "update")
  resetPassword(@AuthContext() context: BusinessAuthContext | null, @Param("id") id: string, @Req() req: any) {
    return run(() => auth().identity.adminResetPassword(id, {
      ...requestContext(req),
      actorId: context?.user.id,
    }))
  }

  @Post("/:id/revoke-sessions")
  @Tenant()
  @Can("session", "delete")
  revokeSessions(@AuthContext() context: BusinessAuthContext | null, @Param("id") id: string, @Req() req: any) {
    return run(async () => {
      await auth().identity.revokeAllSessions(id, undefined, {
        ...requestContext(req),
        actorId: context?.user.id,
      })
      return {success: true}
    })
  }
}
