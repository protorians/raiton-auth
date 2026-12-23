import {Authenticate, CurrentUser} from "raiton/auth"
import {Body, Controllable, Delete, Get, Hookable, Param, Patch, Post, Put, Req} from "raiton/framework"
import {Input, Output} from "raiton/contracts"
import type {AuthPrincipal} from "raiton/types"
import type {BusinessAuthContext} from "../types.ts"
import {AuthRuntime} from "../kernel.ts"
import {AuthContext, Can, Tenant} from "../decorators.ts"
import {requestContext, run, unauthorized} from "../http/helpers.ts"
import {
  AddMemberBody,
  ApiKeyBody,
  CreateOrganizationBody,
  InviteBody,
  ProfileBody,
  View,
} from "../http/contracts.ts"

function auth() {
  return AuthRuntime.require()
}

@Hookable()
@Controllable("/organizations")
@Authenticate("jwt")
export class OrganizationController {
  @Post()
  @Input(CreateOrganizationBody)
  @Output(View)
  create(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    if (!principal) unauthorized()
    return run(() => auth().organizations.create(principal!.id, body, {
      ...requestContext(req),
      actorId: principal!.id,
    }))
  }

  @Get()
  list(@CurrentUser() principal: AuthPrincipal | null) {
    if (!principal) unauthorized()
    return run(() => auth().organizations.listForUser(principal!.id))
  }

  @Get("/current")
  @Tenant()
  @Output(View)
  current(@AuthContext() context: BusinessAuthContext | null) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      return auth().organizations.current(context!.user.id, context!.tenant!.id)
    })
  }

  @Patch("/current")
  @Tenant()
  @Can("organization", "update")
  @Input(CreateOrganizationBody)
  update(
    @AuthContext() context: BusinessAuthContext | null,
    @Body() body: any,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      return auth().organizations.update(context!.user.id, context!.tenant!.id, body, requestContext(req))
    })
  }

  @Delete("/current")
  @Tenant()
  @Can("organization", "delete")
  remove(@AuthContext() context: BusinessAuthContext | null, @Req() req: any) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      await auth().organizations.softDelete(context!.user.id, context!.tenant!.id, requestContext(req))
      return {success: true}
    })
  }

  @Put("/current/select")
  @Tenant({optional: true})
  select(
    @CurrentUser() principal: AuthPrincipal | null,
    @Body() body: {organizationId: string},
    @Req() req: any,
  ) {
    if (!principal) unauthorized()
    return run(() => auth().organizations.switchOrganization(principal!.id, body.organizationId, requestContext(req)))
  }

  @Get("/current/members")
  @Tenant()
  @Can("member", "read")
  members(
    @AuthContext() context: BusinessAuthContext | null,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      return auth().organizations.listMembers(context!.tenant!.id, {
        status: req?.query?.status,
        limit: req?.query?.limit ? Number(req.query.limit) : undefined,
        offset: req?.query?.offset ? Number(req.query.offset) : undefined,
      })
    })
  }

  @Post("/current/members")
  @Tenant()
  @Can("member", "create")
  @Input(AddMemberBody)
  addMember(
    @AuthContext() context: BusinessAuthContext | null,
    @Body() body: any,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      return auth().organizations.addMember(
        context!.user.id,
        context!.tenant!.id,
        body.userId,
        body.roleId,
        requestContext(req),
      )
    })
  }

  @Delete("/current/members/:userId")
  @Tenant()
  @Can("member", "delete")
  removeMember(
    @AuthContext() context: BusinessAuthContext | null,
    @Param("userId") userId: string,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      await auth().organizations.removeMember(context!.user.id, context!.tenant!.id, userId, requestContext(req))
      return {success: true}
    })
  }

  @Post("/current/invitations")
  @Tenant()
  @Can("invitation", "create")
  @Input(InviteBody)
  invite(
    @AuthContext() context: BusinessAuthContext | null,
    @Body() body: any,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      const result = await auth().organizations.invite(
        context!.user.id,
        context!.tenant!.id,
        body.target,
        body.roleId,
        requestContext(req),
      )
      return {invitationId: result.invitation.id, expiresAt: result.invitation.expiresAt}
    })
  }

  @Get("/current/invitations")
  @Tenant()
  @Can("invitation", "read")
  invitations(@AuthContext() context: BusinessAuthContext | null) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      const invitations = await auth().organizations.listInvitations(context!.tenant!.id)
      return invitations.map(({tokenHash, ...invitation}) => invitation)
    })
  }

  @Post("/current/api-keys")
  @Tenant()
  @Can("api-key", "create")
  @Input(ApiKeyBody)
  createKey(
    @AuthContext() context: BusinessAuthContext | null,
    @Body() body: any,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      const result = await auth().organizations.createApiKey(
        context!.user.id,
        context!.tenant!.id,
        body.name,
        {expiresAt: body.expiresAt, type: body.type},
        requestContext(req),
      )
      return {apiKey: result.apiKey, secret: result.secret, warning: "Ce secret ne sera plus jamais affiché."}
    })
  }

  @Get("/current/api-keys")
  @Tenant()
  @Can("api-key", "read")
  // Pas de méthode nommée `keys` : dans le validateur de réponses Raiton,
  // `apiResponses[propertyKey]` hériterait de `Array.prototype.keys`.
  listKeys(@AuthContext() context: BusinessAuthContext | null) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      return auth().organizations.listApiKeys(context!.tenant!.id)
    })
  }

  @Delete("/current/api-keys/:id")
  @Tenant()
  @Can("api-key", "delete")
  revokeKey(
    @AuthContext() context: BusinessAuthContext | null,
    @Param("id") id: string,
    @Req() req: any,
  ) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      await auth().organizations.revokeApiKey(context!.user.id, context!.tenant!.id, id, requestContext(req))
      return {success: true}
    })
  }

  @Get("/current/api-access/public")
  @Tenant()
  publicKey(@AuthContext() context: BusinessAuthContext | null) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      const keys = await auth().organizations.listApiKeys(context!.tenant!.id)
      return {keys: keys.filter(key => key.type === "public").map(key => ({id: key.id, publicId: key.publicId, name: key.name}))}
    })
  }
}

@Hookable()
@Controllable("/invitations")
@Authenticate("jwt")
export class InvitationController {
  @Post("/:token/accept")
  accept(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("token") token: string,
    @Req() req: any,
  ) {
    if (!principal) unauthorized()
    return run(() => auth().organizations.acceptInvitation(principal!.id, token, requestContext(req)))
  }
}
