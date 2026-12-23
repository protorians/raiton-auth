import {Authenticate, CurrentUser, Public} from "raiton/auth"
import {Body, Controllable, Delete, Get, Hookable, Param, Patch, Post, Req} from "raiton/framework"
import {Input} from "raiton/contracts"
import type {AuthPrincipal} from "raiton/types"
import type {BusinessAuthContext} from "../types.ts"
import {AuthRuntime} from "../kernel.ts"
import {AuthContext, Can, Tenant} from "../decorators.ts"
import {requestContext, run, unauthorized} from "../http/helpers.ts"
import {
  MfaCompleteBody,
  OAuthAuthorizeBody,
  OAuthClientBody,
  OAuthTokenBody,
  OtpRequestBody,
  OtpVerifyBody,
  TotpVerifyBody,
  View,
  WebAuthnAuthBody,
  WebAuthnRegisterBody,
} from "../http/contracts.ts"

function auth() {
  return AuthRuntime.require()
}

@Hookable()
@Controllable("/auth/otp")
export class OtpController {
  @Post("/request")
  @Public()
  @Input(OtpRequestBody)
  request(@Body() body: any, @Req() req: any) {
    return run(() => auth().federation.requestOtp(body, requestContext(req)))
  }

  @Post("/verify")
  @Public()
  @Input(OtpVerifyBody)
  verify(@Body() body: any, @Req() req: any) {
    return run(() => auth().federation.verifyOtp(body, requestContext(req)))
  }
}

@Hookable()
@Controllable("/auth/mfa")
@Authenticate("jwt")
export class MfaController {
  @Get("/methods")
  methods(@CurrentUser() principal: AuthPrincipal | null) {
    if (!principal) unauthorized()
    return run(() => auth().federation.methods(principal!.id))
  }

  @Post("/totp/enroll")
  enroll(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    if (!principal) unauthorized()
    return run(() => auth().federation.enrollTotp(principal!.id, requestContext(req)))
  }

  @Post("/totp/verify")
  @Input(TotpVerifyBody)
  verifyTotp(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    if (!principal) unauthorized()
    return run(() => auth().federation.verifyTotpEnrollment(
      principal!.id,
      body.factorId,
      body.code,
      requestContext(req),
    ))
  }

  @Post("/recovery/generate")
  recovery(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    if (!principal) unauthorized()
    return run(async () => ({
      recoveryCodes: await auth().federation.generateRecoveryCodes(principal!.id, requestContext(req)),
      warning: "Ces codes ne seront plus jamais affichés.",
    }))
  }

  @Post("/recovery/verify")
  @Public()
  @Input(MfaCompleteBody)
  verifyRecovery(@Body() body: any, @Req() req: any) {
    return run(() => auth().federation.completeMfa(body.mfaToken, body.code, requestContext(req)))
  }

  @Post("/webauthn/register/options")
  registerOptions(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    if (!principal) unauthorized()
    return run(() => auth().federation.webauthnRegisterOptions(principal!.id, requestContext(req)))
  }

  @Post("/webauthn/register/verify")
  @Input(WebAuthnRegisterBody)
  registerVerify(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    if (!principal) unauthorized()
    return run(async () => {
      await auth().federation.webauthnRegisterVerify(principal!.id, body, requestContext(req))
      return {success: true}
    })
  }

  @Post("/webauthn/auth/options")
  @Public()
  authOptions(@Body() body: {identifier?: string}) {
    return run(() => auth().federation.webauthnAuthOptions(body?.identifier))
  }

  @Post("/webauthn/auth/verify")
  @Public()
  @Input(WebAuthnAuthBody)
  authVerify(@Body() body: any, @Req() req: any) {
    return run(() => auth().federation.webauthnAuthVerify(body, requestContext(req)))
  }

  @Delete("/methods/:id")
  remove(@CurrentUser() principal: AuthPrincipal | null, @Param("id") id: string, @Req() req: any) {
    if (!principal) unauthorized()
    return run(async () => {
      await auth().federation.removeMethod(principal!.id, id, requestContext(req))
      return {success: true}
    })
  }
}

@Hookable()
@Controllable("/oauth")
export class OAuthController {
  @Get("/authorize")
  @Authenticate("jwt")
  authorize(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    if (!principal) unauthorized()
    return run(() => auth().federation.authorize(principal!.id, {
      clientId: String(req?.query?.client_id ?? ""),
      redirectUri: String(req?.query?.redirect_uri ?? ""),
      scopes: String(req?.query?.scope ?? "").split(/\s+/).filter(Boolean),
      state: req?.query?.state,
      codeChallenge: String(req?.query?.code_challenge ?? ""),
      codeChallengeMethod: req?.query?.code_challenge_method,
    }))
  }

  @Post("/authorize/decision")
  @Authenticate("jwt")
  decision(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    if (!principal) unauthorized()
    return run(async () => {
      await auth().federation.grantConsent(principal!.id, body, requestContext(req))
      return auth().federation.authorize(principal!.id, body)
    })
  }

  @Post("/token")
  @Public()
  @Input(OAuthTokenBody)
  token(@Body() body: any) {
    return run(() => auth().federation.token({
      grantType: body.grant_type,
      clientId: body.client_id,
      clientSecret: body.client_secret,
      code: body.code,
      redirectUri: body.redirect_uri,
      codeVerifier: body.code_verifier,
      refreshToken: body.refresh_token,
    }))
  }

  @Get("/userinfo")
  @Public()
  userinfo(@Req() req: any) {
    return run(async () => {
      const headers = req?.req?.headers ?? req?.headers
      const header = headers && typeof headers.get === "function"
        ? headers.get("authorization")
        : headers?.authorization
      const token = String(header ?? "").replace(/^Bearer\s+/i, "") || String(req?.query?.access_token ?? "")
      return auth().federation.userinfo(token)
    })
  }

  @Post("/revoke")
  @Public()
  revoke(@Body() body: {token: string}, @Req() req: any) {
    return run(async () => {
      await auth().federation.revokeOAuthToken(body.token, requestContext(req))
      return {success: true}
    })
  }

  @Post("/introspect")
  @Public()
  introspect(@Body() body: {token: string}) {
    return run(() => auth().federation.introspect(body.token))
  }

  @Post("/scopes")
  @Authenticate("jwt")
  @Tenant()
  @Can("oauth-scope", "create")
  createScope(@AuthContext() context: BusinessAuthContext | null, @Body() body: any, @Req() req: any) {
    return run(async () => {
      await auth().federation.createOAuthScope(context!.user.id, body, requestContext(req))
      return {success: true}
    })
  }

  @Patch("/scopes/:name")
  @Authenticate("jwt")
  @Tenant()
  @Can("oauth-scope", "update")
  updateScope(@AuthContext() context: BusinessAuthContext | null, @Param("name") name: string, @Body() body: any, @Req() req: any) {
    return run(async () => {
      await auth().federation.updateOAuthScope(context!.user.id, name, body, requestContext(req))
      return {success: true}
    })
  }

  @Delete("/scopes/:name")
  @Authenticate("jwt")
  @Tenant()
  @Can("oauth-scope", "delete")
  deleteScope(@AuthContext() context: BusinessAuthContext | null, @Param("name") name: string, @Req() req: any) {
    return run(async () => {
      await auth().federation.deleteOAuthScope(context!.user.id, name, requestContext(req))
      return {success: true}
    })
  }

  @Get("/clients")
  @Authenticate("jwt")
  @Tenant()
  @Can("oauth-client", "read")
  listClients(@AuthContext() context: BusinessAuthContext | null) {
    return run(() => auth().federation.listClients(context?.tenant?.id ?? null))
  }

  @Post("/clients")
  @Authenticate("jwt")
  @Tenant()
  @Can("oauth-client", "create")
  @Input(OAuthClientBody)
  createClient(
    @AuthContext() context: BusinessAuthContext | null,
    @Body() body: any,
    @Req() req: any,
  ) {
    return run(() => auth().federation.registerClient(
      context!.user.id,
      {...body, organizationId: context?.tenant?.id ?? null},
      requestContext(req),
    ))
  }

  @Patch("/clients/:id")
  @Authenticate("jwt")
  @Tenant()
  @Can("oauth-client", "update")
  updateClient(@AuthContext() context: BusinessAuthContext | null, @Param("id") id: string, @Body() body: any, @Req() req: any) {
    return run(() => auth().federation.updateClient(context!.user.id, id, body, requestContext(req)))
  }

  @Delete("/clients/:id")
  @Authenticate("jwt")
  @Tenant()
  @Can("oauth-client", "delete")
  deleteClient(@AuthContext() context: BusinessAuthContext | null, @Param("id") id: string) {
    return run(async () => {
      await auth().federation.updateClient(context!.user.id, id, {status: "disabled"}, {})
      return {success: true}
    })
  }

  @Get("/scopes")
  @Public()
  scopes() {
    return run(() => auth().federation.listScopes())
  }
}

@Hookable()
@Controllable("/.well-known")
export class WellKnownController {
  @Get("/openid-configuration")
  @Public()
  discovery() {
    return run(() => auth().federation.discovery())
  }

  @Get("/jwks.json")
  @Public()
  jwks() {
    return run(() => auth().federation.jwks())
  }
}
