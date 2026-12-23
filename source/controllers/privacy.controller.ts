import {Authenticate, CurrentUser, Public} from "raiton/auth"
import {Body, Controllable, Delete, Get, Hookable, Param, Patch, Post, Req} from "raiton/framework"
import {Input} from "raiton/contracts"
import type {AuthPrincipal} from "raiton/types"
import type {BusinessAuthContext} from "../types.ts"
import {AuthRuntime} from "../kernel.ts"
import {AuthContext, Can, Tenant} from "../decorators.ts"
import {requestContext, run, unauthorized} from "../http/helpers.ts"
import {ConsentBody, DocumentBody} from "../http/contracts.ts"

function auth() {
  return AuthRuntime.require()
}

@Hookable()
@Controllable("/privacy")
export class PrivacyController {
  @Get("/documents")
  @Public()
  documents(@Req() req: any) {
    return run(() => auth().privacy.currentDocuments((req?.query?.tenantId as string) ?? null))
  }

  @Get("/documents/:type/:version")
  @Public()
  document(
    @Param("type") type: string,
    @Param("version") version: string,
    @Req() req: any,
  ) {
    return run(() => auth().privacy.document(
      type,
      version,
      (req?.query?.language as string) ?? "fr",
      (req?.query?.tenantId as string) ?? null,
    ))
  }

  @Get("/consents")
  @Authenticate("jwt")
  consents(@CurrentUser() principal: AuthPrincipal | null, @AuthContext() context: BusinessAuthContext | null) {
    if (!principal) unauthorized()
    return run(() => auth().privacy.consentStatus(principal!.id, context?.tenant?.id ?? null))
  }

  @Post("/consents")
  @Authenticate("jwt")
  @Input(ConsentBody)
  accept(
    @CurrentUser() principal: AuthPrincipal | null,
    @Body() body: any,
    @Req() req: any,
  ) {
    if (!principal) unauthorized()
    return run(() => auth().privacy.acceptConsent(
      principal!.id,
      {documentId: body.documentId, purpose: body.purpose, accepted: true},
      requestContext(req),
    ))
  }

  @Delete("/consents/:purpose")
  @Authenticate("jwt")
  revoke(@CurrentUser() principal: AuthPrincipal | null, @Param("purpose") purpose: string, @Req() req: any) {
    if (!principal) unauthorized()
    return run(() => auth().privacy.revokeConsent(principal!.id, purpose, requestContext(req)))
  }

  @Post("/requests/export")
  @Authenticate("jwt")
  requestExport(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    if (!principal) unauthorized()
    return run(() => auth().privacy.requestExport(principal!.id, {
      idempotencyKey: body?.idempotencyKey,
    }, requestContext(req)))
  }

  @Post("/requests/deletion")
  @Authenticate("jwt")
  requestDeletion(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    if (!principal) unauthorized()
    return run(() => auth().privacy.requestDeletion(principal!.id, body?.reason, {
      idempotencyKey: body?.idempotencyKey,
    }, requestContext(req)))
  }

  @Get("/requests")
  @Authenticate("jwt")
  requests(@CurrentUser() principal: AuthPrincipal | null) {
    if (!principal) unauthorized()
    return run(() => auth().privacy.requests(principal!.id))
  }

  @Get("/requests/:id")
  @Authenticate("jwt")
  request(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string) {
    if (!principal) unauthorized()
    return run(() => auth().privacy.requestDetail(principal!.id, id))
  }

  @Post("/requests/:id/cancel")
  @Authenticate("jwt")
  cancel(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    if (!principal) unauthorized()
    return run(() => auth().privacy.cancelRequest(principal!.id, id, requestContext(req)))
  }

  @Get("/export/:token")
  @Public()
  download(@Param("token") token: string, @Req() req: any) {
    return run(() => auth().privacy.downloadExport(token, requestContext(req)))
  }
}

@Hookable()
@Controllable("/privacy/admin")
@Authenticate("jwt")
export class PrivacyAdminController {
  @Get("/documents")
  @Tenant({optional: true})
  @Can("document", "read")
  documents(@AuthContext() context: BusinessAuthContext | null) {
    return run(() => auth().adapter.legalDocuments.findMany(
      context?.tenant?.id ? {tenantId: context.tenant.id} : undefined,
      {orderBy: "effectiveAt", order: "desc"},
    ))
  }

  @Patch("/documents/:id")
  @Tenant({optional: true})
  @Can("document", "update")
  updateDocument(@AuthContext() context: BusinessAuthContext | null, @Param("id") id: string, @Body() body: any, @Req() req: any) {
    return run(async () => {
      const updated = await auth().adapter.legalDocuments.update(id, {
        ...(body.title !== undefined ? {title: body.title} : {}),
        ...(body.body !== undefined ? {body: body.body} : {}),
        ...(body.effectiveAt !== undefined ? {effectiveAt: body.effectiveAt} : {}),
        ...(body.isCurrent !== undefined ? {isCurrent: body.isCurrent} : {}),
      })
      return updated
    })
  }

  @Delete("/documents/:id")
  @Tenant({optional: true})
  @Can("document", "delete")
  deleteDocument(@AuthContext() context: BusinessAuthContext | null, @Param("id") id: string) {
    return run(async () => {
      await auth().adapter.legalDocuments.update(id, {
        isCurrent: false,
        deletedAt: new Date().toISOString(),
      })
      return {success: true}
    })
  }

  @Post("/documents")
  @Tenant({optional: true})
  @Can("document", "create")
  @Input(DocumentBody)
  publish(
    @AuthContext() context: BusinessAuthContext | null,
    @Body() body: any,
    @Req() req: any,
  ) {
    return run(() => auth().privacy.publishDocument(
      context!.user.id,
      {...body, tenantId: context?.tenant?.id ?? null},
      requestContext(req),
    ))
  }

  @Get("/requests")
  @Tenant()
  @Can("privacy", "read")
  async requests(@AuthContext() context: BusinessAuthContext | null, @Req() req: any) {
    return run(async () => {
      if (!context?.tenant) unauthorized()
      const all = await auth().adapter.privacyRequests.findMany(
        {tenantId: context!.tenant!.id},
        {orderBy: "createdAt", order: "desc"},
      )
      return all
    })
  }

  @Patch("/requests/:id")
  @Tenant()
  @Can("privacy", "update")
  process(@Param("id") id: string, @Body() body: any, @Req() req: any) {
    return run(async () => {
      if (body?.status === "cancelled") return auth().privacy.cancelRequest(body.userId, id, requestContext(req))
      return auth().adapter.privacyRequests.update(id, {
        status: body?.status ?? "in_progress",
        result: body?.result,
      })
    })
  }

  @Get("/retention")
  @Tenant()
  @Can("privacy", "read")
  retention(@AuthContext() context: BusinessAuthContext | null) {
    return run(() => auth().privacy.retentionPolicies(context?.tenant?.id ?? null))
  }

  @Post("/retention")
  @Tenant()
  @Can("privacy", "update")
  setRetention(@AuthContext() context: BusinessAuthContext | null, @Body() body: any, @Req() req: any) {
    return run(() => auth().privacy.upsertRetentionPolicy(context!.user.id, {
      category: body.category,
      durationDays: Number(body.durationDays),
      legalBasis: body.legalBasis,
      tenantId: context?.tenant?.id ?? null,
    }, requestContext(req)))
  }
}

@Hookable()
@Controllable("/audit")
@Authenticate("jwt")
export class AuditController {
  @Get("/events")
  @Tenant()
  @Can("audit", "read")
  events(@AuthContext() context: BusinessAuthContext | null, @Req() req: any) {
    return run(() => auth().privacy.auditEvents({
      actorId: req?.query?.actorId,
      tenantId: context?.tenant?.id ?? undefined,
      type: req?.query?.type,
      from: req?.query?.from ?? undefined,
      to: req?.query?.to ?? undefined,
      limit: req?.query?.limit ? Number(req.query.limit) : undefined,
      offset: req?.query?.offset ? Number(req.query.offset) : undefined,
    }))
  }
}

@Hookable()
@Controllable("/user-activity")
@Authenticate("jwt")
export class ActivityController {
  @Get()
  @Tenant()
  @Can("activity", "read")
  list(@AuthContext() context: BusinessAuthContext | null, @Req() req: any) {
    return run(() => auth().privacy.activities({
      userId: req?.query?.userId,
      tenantId: context?.tenant?.id ?? undefined,
      module: req?.query?.module ?? undefined,
      from: req?.query?.from ?? undefined,
      to: req?.query?.to ?? undefined,
      limit: req?.query?.limit ? Number(req.query.limit) : undefined,
      offset: req?.query?.offset ? Number(req.query.offset) : undefined,
    }))
  }
}
