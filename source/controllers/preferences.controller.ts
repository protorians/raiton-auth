import {Authenticate, CurrentUser} from "raiton/auth"
import {Body, Controllable, Delete, Get, Hookable, Param, Post, Put, Req} from "raiton/framework"
import {Input} from "raiton/contracts"
import type {AuthPrincipal} from "raiton/types"
import type {BusinessAuthContext} from "../types.ts"
import {AuthRuntime} from "../kernel.ts"
import {AuthContext, Can, Tenant} from "../decorators.ts"
import {requestContext, run, unauthorized} from "../http/helpers.ts"
import {PreferenceBody, SettingBody, View} from "../http/contracts.ts"

function auth() {
  return AuthRuntime.require()
}

async function sessionDevice(principal: AuthPrincipal | null): Promise<string | null> {
  if (!principal?.sessionId) return null
  const session = await auth().adapter.sessions.findById(principal.sessionId)
  return session?.deviceId ?? null
}

@Hookable()
@Controllable("/user-preferences")
@Authenticate("jwt")
export class UserPreferencesController {
  @Get()
  list(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    if (!principal) unauthorized()
    return run(async () => auth().preferences.listUserPreferences(
      principal!.id,
      (req?.query?.organizationId as string) ?? null,
      await sessionDevice(principal),
    ))
  }

  @Get("/last-organization")
  lastOrganization(@CurrentUser() principal: AuthPrincipal | null) {
    if (!principal) unauthorized()
    return run(() => auth().preferences.lastOrganization(principal!.id))
  }

  @Put("/last-organization")
  setLastOrganization(
    @CurrentUser() principal: AuthPrincipal | null,
    @Body() body: {organizationId: string},
    @Req() req: any,
  ) {
    if (!principal) unauthorized()
    return run(() => auth().preferences.setLastOrganization(principal!.id, body.organizationId, requestContext(req)))
  }

  @Put("/sync")
  sync(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    if (!principal) unauthorized()
    return run(() => auth().preferences.sync(
      principal!.id,
      body.entries ?? [],
      body.organizationId,
      requestContext(req),
    ))
  }

  @Get("/:key")
  get(@CurrentUser() principal: AuthPrincipal | null, @Param("key") key: string, @Req() req: any) {
    if (!principal) unauthorized()
    return run(async () => auth().preferences.resolve(principal!.id, key, {
      deviceId: await sessionDevice(principal),
      organizationId: (req?.query?.organizationId as string) ?? null,
    }))
  }

  @Put("/:key")
  @Input(PreferenceBody)
  async set(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("key") key: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    if (!principal) unauthorized()
    return run(async () => {
      const session = principal!.sessionId ? await auth().adapter.sessions.findById(principal!.sessionId) : null
      const requested = body.deviceId as string | undefined
      if (requested && session?.deviceId && requested !== session.deviceId) {
        return Promise.reject(Object.assign(new Error("Appareil non reconnu"), {status: 403, code: "AUTH_SESSION_UNKNOWN"}))
      }
      return auth().preferences.setUserPreference(principal!.id, key, body.value, {
        deviceId: body.scope === "device" ? session?.deviceId ?? null : null,
        tenantId: (req?.query?.organizationId as string) ?? session?.tenantId ?? null,
      }, requestContext(req))
    })
  }

  @Delete("/:key")
  remove(@CurrentUser() principal: AuthPrincipal | null, @Param("key") key: string, @Req() req: any) {
    if (!principal) unauthorized()
    return run(async () => {
      await auth().preferences.deletePreference(principal!.id, key, {
        deviceId: await sessionDevice(principal),
      }, requestContext(req))
      return {success: true}
    })
  }
}

@Hookable()
@Controllable("/organization-preferences")
@Authenticate("jwt")
export class OrganizationPreferencesController {
  @Get()
  @Tenant()
  list(@AuthContext() context: BusinessAuthContext | null) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      return auth().preferences.listOrganizationPreferences(context!.tenant!.id)
    })
  }

  @Put("/:key")
  @Tenant()
  @Can("setting", "update")
  set(
    @AuthContext() context: BusinessAuthContext | null,
    @Param("key") key: string,
    @Body() body: any,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      return auth().preferences.setOrganizationPreference(
        context!.user.id,
        context!.tenant!.id,
        key,
        body.value,
        requestContext(req),
      )
    })
  }
}

@Hookable()
@Controllable("/settings")
@Authenticate("jwt")
export class SettingsController {
  @Get()
  @Tenant({optional: true})
  list(@CurrentUser() principal: AuthPrincipal | null, @AuthContext() context: BusinessAuthContext | null) {
    if (!principal) unauthorized()
    return run(async () => auth().preferences.listResolvedSettings(
      principal!.id,
      context?.tenant?.id ?? null,
      await sessionDevice(principal),
    ))
  }

  @Put()
  @Tenant()
  @Can("setting", "update")
  @Input(SettingBody)
  set(
    @AuthContext() context: BusinessAuthContext | null,
    @Body() body: any,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      return auth().preferences.setSetting(context!.user.id, context!.tenant!.id, body, requestContext(req))
    })
  }

  @Delete("/:id")
  @Tenant()
  @Can("setting", "update")
  async remove(@AuthContext() context: BusinessAuthContext | null, @Param("id") id: string) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      await auth().adapter.settings.update(id, {status: "deleted"})
      return {success: true}
    })
  }
}

@Hookable()
@Controllable("/settings")
@Authenticate("jwt")
export class SettingsTransferController {
  @Get("/export")
  export(@CurrentUser() principal: AuthPrincipal | null, @AuthContext() context: BusinessAuthContext | null) {
    if (!principal) unauthorized()
    return run(() => auth().preferences.export(principal!.id, context?.tenant?.id ?? null))
  }

  @Post("/import")
  import(
    @CurrentUser() principal: AuthPrincipal | null,
    @AuthContext() context: BusinessAuthContext | null,
    @Body() body: any,
    @Req() req: any,
  ) {
    if (!principal) unauthorized()
    return run(() => auth().preferences.import(principal!.id, body, context?.tenant?.id ?? null, requestContext(req)))
  }
}
