import {Authenticate, CurrentUser, Public} from "raiton/auth"
import {Body, Controllable, Delete, Get, HealthCheck, Hookable, Param, Patch, Post, Put, Req} from "raiton/framework"
import {Input, Output} from "raiton/contracts"
import type {AuthPrincipal} from "raiton/types"
import {AuthRuntime} from "../kernel.ts"
import {authHealth} from "../plugin.ts"
import {AuthError, AUTH_ERRORS} from "../errors.ts"
import {requestContext, run, unauthorized} from "../http/helpers.ts"
import {
  ChangePasswordBody,
  MfaCompleteBody,
  PinBody,
  ProfileBody,
  RefreshBody,
  SignInBody,
  SignUpBody,
  View,
} from "../http/contracts.ts"

function auth() {
  return AuthRuntime.require()
}

@Hookable()
@Controllable("/auth")
export class AuthController {
  @Get("/health")
  @Public()
  @HealthCheck({summary: "Santé de @raiton/auth"})
  @Output(View)
  health() {
    return run(() => authHealth())
  }

  @Post("/sign-up")
  @Public()
  @Input(SignUpBody)
  @Output(View)
  signUp(@Body() body: any, @Req() req: any) {
    return run(() => auth().identity.signUp(body, requestContext(req)))
  }

  @Post("/sign-in")
  @Public()
  @Input(SignInBody)
  @Output(View)
  signIn(@Body() body: any, @Req() req: any) {
    return run(() => auth().identity.signIn(body, requestContext(req)))
  }

  @Post("/refresh")
  @Public()
  @Input(RefreshBody)
  @Output(View)
  refresh(@Body() body: any, @Req() req: any) {
    return run(() => auth().identity.refresh(body.refreshToken, requestContext(req)))
  }

  @Post("/mfa/complete")
  @Public()
  @Input(MfaCompleteBody)
  @Output(View)
  completeMfa(@Body() body: any, @Req() req: any) {
    return run(() => auth().federation.completeMfa(body.mfaToken, body.code, requestContext(req)))
  }

  @Post("/logout")
  @Authenticate("jwt")
  logout(@CurrentUser() principal: AuthPrincipal | null, @Req() req: any) {
    if (!principal?.sessionId) unauthorized()
    return run(async () => {
      await auth().identity.logout(principal!.sessionId!, requestContext(req))
      return {success: true}
    })
  }

  @Get("/me")
  @Authenticate("jwt")
  @Output(View)
  me(@CurrentUser() principal: AuthPrincipal | null) {
    if (!principal) unauthorized()
    return run(() => auth().identity.getProfile(principal!.id))
  }

  @Patch("/me")
  @Authenticate("jwt")
  @Input(ProfileBody)
  @Output(View)
  updateMe(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any) {
    if (!principal) unauthorized()
    return run(() => auth().identity.updateProfile(principal!.id, body))
  }

  @Get("/sessions")
  @Authenticate("jwt")
  sessions(@CurrentUser() principal: AuthPrincipal | null) {
    if (!principal) unauthorized()
    return run(() => auth().identity.listSessions(principal!.id, principal!.sessionId))
  }

  @Delete("/sessions/:id")
  @Authenticate("jwt")
  revokeSession(
    @CurrentUser() principal: AuthPrincipal | null,
    @Param("id") id: string,
    @Req() req: any,
  ) {
    if (!principal) unauthorized()
    return run(async () => {
      await auth().identity.revokeSession(principal!.id, id, requestContext(req))
      return {success: true}
    })
  }

  @Post("/change-password")
  @Authenticate("jwt")
  @Input(ChangePasswordBody)
  changePassword(
    @CurrentUser() principal: AuthPrincipal | null,
    @Body() body: any,
    @Req() req: any,
  ) {
    if (!principal) unauthorized()
    return run(async () => {
      await auth().identity.changePassword(
        principal!.id,
        body.oldPassword,
        body.newPassword,
        principal!.sessionId,
        requestContext(req),
      )
      return {success: true}
    })
  }

  @Get("/pin/status")
  @Authenticate("jwt")
  pinStatus(@CurrentUser() principal: AuthPrincipal | null) {
    if (!principal) unauthorized()
    return run(() => auth().identity.pinStatus(principal!.id))
  }

  @Post("/pin")
  @Authenticate("jwt")
  @Input(PinBody)
  setPin(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    if (!principal) unauthorized()
    return run(async () => {
      await auth().identity.setPin(principal!.id, body.pin, requestContext(req))
      return {success: true}
    })
  }

  @Put("/pin")
  @Authenticate("jwt")
  @Input(PinBody)
  changePin(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any, @Req() req: any) {
    if (!principal) unauthorized()
    if (!body.oldPin) return run(() => Promise.reject(new AuthError(AUTH_ERRORS.PIN_INVALID)))
    return run(async () => {
      await auth().identity.changePin(principal!.id, body.oldPin, body.pin, requestContext(req))
      return {success: true}
    })
  }

  @Post("/verify-pin")
  @Authenticate("jwt")
  @Input(PinBody)
  verifyPin(@CurrentUser() principal: AuthPrincipal | null, @Body() body: any) {
    if (!principal) unauthorized()
    return run(async () => ({valid: await auth().identity.verifyPin(principal!.id, body.pin)}))
  }
}
