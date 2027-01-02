# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Conformance to contract 1.77.

### Changed

- `batchCheck` (REST and gRPC) sends more than 100 checks as several requests, in order; an `action`
  or `scope` of more than 256 bytes of UTF-8 is a `ValidationError` before any request (§11.2 rule 15).
- Optional `callbackConfigId` and `iss` on `ssoComplete`, `ssoCompleteOauth2`, `completeProviderLink`
  and `completeProviderLinkStepUp` (§12.1 rule 12e); `emailVerified` on the gRPC `UserInfo` (§1.1).
- Re-vendored the contract 1.77 artifacts and regenerated the management layer (218 operations).
  New members widen several generated records, so code that constructs them positionally must
  pass them.

### Security

- An organization or tenant id taken from the session goes out only under the credentials of that
  session: when another thread signs in or out in between, the call fails with `AuthError` and sends
  nothing. Management calls, `opaqueEnrollmentForSelf` and the gRPC checks (§27.4 rule 3, TA-49, R-29).
- `logout()` ends the session that is current when it is called. While a refresh of an earlier session
  was still in flight, it waited for that refresh and logged out with its result: the earlier session
  ended, and the current one stayed live at the server (contract 1.77, §9 rule 9, TA-49).
- After a newer sign-in, an overtaken `loginOpaque` sends neither `login/finish` nor the password of
  its fallback; before, only a `logout()` or `close()` stopped them. `deviceLogin` overtaken during
  discovery no longer starts the grant (§9 rules 9 and 10, TA-49).
- `ssoComplete`, `ssoCompleteOauth2`, `ssoCompleteHandoff`, `loginClientCredentials`, `deviceLogin` and
  `cibaAwait` on a closed client throw `NetworkError` and send nothing; the three `ssoComplete*` calls
  signed it in again (§18.1, TA-49). So do `oidcDiscover`, `introspect`, `revoke`, `ssoStart`,
  `ssoStartOauth2`, `ssoProviders`, `deviceAuthorize`, `tokenExchange`, `logoutUrl`,
  `verifyLogoutToken` and the UMA calls.
- The UMA Protection API (`/uma2/perm`, `/uma2/rreg/*`) carries only the PAT the caller gave: a
  signed-in client no longer replaces it with its own token, adds cookies, or refreshes after a `401`
  (§20.2 rule 1, TA-48).
- The second factor on changes of sign-in factors and provider links (contract 1.77, TA-48):
  `SecondFactorRequired` (a sub-type of `AuthzError`), `SecondFactorProof`, overloads that take it on
  `mfaConfirm`, `webauthnRegisterFinish`, `users().deleteMfaMethod`, `users().resetMfa` and the
  provider-link operations, and `webauthnStepUpStart`. A request that carries a proof is sent once.
- `IntrospectionResult` carries `cnf`, `aud` and `permissions`, which the REST answer already had and
  the type dropped: a caller that decides on `introspect` MUST apply `cnf` (§10.1 rule 9, TA-54).
- A batch check answered with fewer or more results than checks asked is a `NetworkError` (TA-54).
- The revocation feed is fetched in the background, one flight at a time with a 5 s timeout; only the
  first fetch is waited for. A held set ages out after the document's `ttl`, only a `200` is read,
  and three failures in a row are logged (§10.4 rule 2, TA-43).
- `SsfReceiver` fetches keys on a thread of its own, shared by every caller that needs it; an
  interrupted caller neither fails the fetch nor opens the once-a-minute limit (§32.7, TA-43).
- The reactor runtime checks an event's signature over the received bytes, refuses a body over 1 MiB
  or nested over 128 levels before hashing it, decodes once with duplicate names refused, and settles
  every delivery without requeue. A handler or listener is abandoned after `timeout_ms`; it runs on a
  thread of its own, so thread-local context of the consumer thread is not visible to it. A UUID has
  one spelling (§22.2, §22.3, §22.10, TA-42).
- `AuthzRequester` refuses a request over 65536 bytes before signing it (§8).
- The §28 guard exempts a path from authentication only when it is
  `/.well-known/oauth-protected-resource` or below it. Another `resourceMetadataUrl` is still
  announced in the challenge, but its path is no longer served without a credential.
- `FactorProof.totpCode` and `stateToken` are `Sensitive` (§5.2 rule 4).
- **Breaking.** `manifest().plan` reports drift of a grant's stated `effect` and scopes as an `Update`,
  which `apply` performs as revoke, then grant. If the grant fails, the step's `restored` is `false`:
  the role holds neither grant until the next apply, and losing a deny widens access (§27.6.1, TA-41).
- **Breaking.** Every address the SDK sends a request to is `https`; `http` is accepted for a
  loopback host only (`localhost`, `127.0.0.0/8`, `[::1]`), with no opt-out. It binds the base URL,
  the gRPC target, JWKS, revocation feed and SSF addresses at build time, and every discovered
  endpoint and redirect before its request (§6, TA-47).
- Only a request to the configured origin (scheme, host and port) carries the session, not any
  request to the same host.
- A client passed to `Builder.httpClient` no longer keeps its own `hostnameVerifier`.
- `Builder.oidcExpectedIssuer` (and `axiam.expected-issuer` for the Spring OIDC login) refuses a
  discovery document that names another issuer (§12.3 rule 6).
- The Spring guard decides the CSRF check from the method on the wire as well as from the one a
  request wrapper reports, so a method override cannot make a request safe (§3).
- **Breaking.** The Spring guard applies the four `@AxiamRequire*` annotations declared on a base
  class, an interface or through a composed annotation, not only on the controller class itself
  (§11.2 rule 14). A route that was open this way now refuses.
- `SECURITY.md` states how to report a vulnerability and which releases are supported.
- CI: the SonarQube job, which holds an OIDC token, no longer builds the checkout; classes
  and dependency jars come from the coverage job.
- Tokens signed with `ES384` (P-384) verify beside `EdDSA` in the JWKS verifier, the ID and logout
  token checks and the SSF receiver (contract 1.77, §12.4). The JWK decides the algorithm.
- **Breaking.** The DPoP verifier accepts `PS256`, `ES256`, `ES384` and `EdDSA` only, each with its
  own key type; `RS256` and other RSA algorithms are refused (§21.7.2, #172). A `jti` of more than
  256 bytes is refused.

## [1.9.0] - 2026-12-31

### Added

- Return the two exports as byte[]

- Report the algorithm of an enrolled credential

- Report the error of a failed role restore

### Changed

- Re-vendored `openapi.json` and `management-registry.json`. The spec gains the browser-only
  `POST /oauth2/authorize/logout`, AXIAM's own sign-out confirmation, which no SDK operation calls.
  The SDK's API is unchanged by this.
- **Contract 1.76** (§34.20). Re-vendored `CONTRACT.md`, `openapi.json`,
  `management-registry.json` and `proto/`; 216 operations in 30 namespaces. The new operations
  need AXIAM 1.9.0 or later.
  **Source:** `DirectoryConfig`, `SetDirectoryConfig`, `UpdateDirectoryConfig`,
  `ServiceAccountResponse`, `AccountLockReport`, `MfaMethodResponse`, `ComplianceReportEntry` and
  `WebauthnCredential` among the records gain a component: positional construction and record
  patterns need it (`WebauthnCredential` keeps its earlier constructor).

- State the AuthError of the three operations that need no session

- re-vendor the contract and describe the exports

- re-vendor the contract and describe the review fixes

- The three text path parameters reach the wire

- State contract 1.76 and that AXIAM asks before ending a live session

- re-vendor contract 1.76 and regenerate the management surface

- Order the new imports

- re-vendor openapi.json and management-registry.json

### Added: contract 1.76

- `emailTemplates()` (8 operations) and `privacy().getOidcConsentClient`.
- `privacy().downloadExport` and `tenants().exportAudit` return the export as `byte[]`, exactly as
  received (they threw it away before). `downloadExport` is never retried: its link works once.
  **Upgrade note:** recompile; the return type was `void`.
- `tokensValidAfter`, `AccountLockReport.addressHistory` (empty when the server sends none),
  `linkDeletionGraceDays` (carried by `ReplacementBodies.from`) and `algorithm` on MFA methods,
  enrolled WebAuthn credentials and compliance report entries.

### Fixed

- A string path parameter stays in its own segment: a space is sent as `%20` (it was `+`), and
  `""`, `"."` and `".."` are refused before any request, in the management surface and in
  `SsfReceiver.poll`.
- `serviceAccounts().rotateSecret` drops the `authenticateDevice()` token of the account it
  rotates: AXIAM 1.9.0 no longer accepts it.
- The authentication filter and the OIDC callback no longer put the verifier's or the token
  endpoint's message into the `401` body; the reason is logged, and a failed fetch of the signing
  keys is logged as a warning.
- `AccountLockReport` and `AddressChange` leave e-mail addresses out of `toString()`.
- A manifest role rebind interrupted while the unassign was refused no longer assigns the previous
  binding again; a binding that may be lost is logged once at `ERROR`.
- A thread interrupted while a rebind's unassign is unanswered no longer aborts that request: the
  server went on with it, could refuse the restore with `409` and then remove the binding. The
  pair now waits for the answer, and a `409` to a restore made without one is logged.
- `plan` and `apply` of one client now wait for each other: a second run that overlapped a role
  rebind could create the binding again without its `tenant_scope`.
- The OIDC callback no longer repeats the link's `error_description`, or an `error` that is not an
  RFC 6749 code, and the filter's `403` is the fixed text `access denied`.
- A management answer that does not decode no longer quotes any of itself in the error, and neither
  does a sign-in or SSF answer.
- A `GET` is redirected only within its origin (or `http` 80 to `https` 443 of the same host); any
  other redirect is a `NetworkError` without the `Location`, and a discovery request carries no
  bearer, also after a `401`. **Upgrade note:** a deployment that redirects reads to another host or port must be
  addressed directly.
- `platform().health`, `platform().ready` and `privacy().cancelDelete` need no session; they were
  refused without one, so an account marked for deletion could not be kept through the SDK.
- `privacy().cancelDelete` is sent once: it spends a single-use token and was retried as a `GET`.
- `ReactorConnections` refuses a URL whose host or port cannot be read: the RabbitMQ client would
  have dialled `localhost` as `guest`.
- The authentication filter answers only its own refusals: an exception thrown further down the chain
  is no longer turned into a `401` or `403`. Its logged reason holds no control character, and a blank
  `axiam.tenant-id` is warned about at start-up.
- `ReactorConnections` no longer puts the broker URL, which can hold a password, into an error or
  its cause.
- `ManifestApi.plan` no longer lets an undeclared `InterruptedException` out.
- `@AxiamRequireAccess` takes a resource id in the 36-character UUID form only. A short form such
  as `1-1-1-1-1`, which `UUID.fromString` pads to another id, is now a `400 invalid_request`.
- **The AMQP event consumer refuses a body of another tenant** (CONTRACT §8, contract 1.76). A
  correctly signed message whose `tenant_id` is not the consumer's `tenantId`, compared as UUIDs,
  is nacked without requeue as `malformed`; the handler does not run and the nonce is not recorded.
  **Upgrade note:** `AmqpConsumer.consume` now throws `ValidationError` for a `tenantId` that is not
  a UUID (a tenant slug, for example), before it subscribes.
- A thread interrupted during a manifest role rebind no longer leaves the subject without the role
  (CONTRACT §27.6.1). The restore of the previous assignment runs where the interrupt does not
  reach it, waits at most as long as the client's timeouts allow one request (30 seconds when they
  set no limit), and the thread stays interrupted afterwards. That includes an interrupt while the
  unassign is in flight. An `InterruptedException` that the HTTP client let out of the rebind is
  now that step's failure in the report.
- `ManifestApi.apply` no longer lets an undeclared `InterruptedException` out from its planning reads
  or its other steps: it is a `NetworkError` (in a step, that step's failure in the report), and the
  thread stays interrupted.

- Send health, ready and cancel_delete without a session

- Send single-use GETs once and follow reads within the origin only

- Guard only the SDK's own checks and quote no sender text in logs or parse errors

- Refuse a broker URL with no readable host and name only the amqp scheme

- Keep the broker URL out of errors

- Run one plan or apply of a client at a time

- Quote nothing of an answer that does not decode

- Repeat nothing of a callback link, and answer 403 with a fixed text

- Do not abort an unassign that has been sent

- Keep InterruptedException from escaping plan

- Read the address history as empty and keep addresses out of toString

- Do not tell an unauthenticated caller why a token was refused

- Restore only a removal of unknown outcome, and log a lost binding

- Drop the adopted token when its account's secret is rotated

- Keep a string path parameter in its own segment

- Emit the rebind's restore deadline from the generator

- Accept only the canonical form of a resource id

- Refuse a signed body that names another tenant

- Keep InterruptedException from escaping apply

- Restore a rebind on an interrupted thread

- Resolve the logout token clock skew as for ID tokens

### Added: the error of a failed role restore (CONTRACT §27.6.1)

- `ApplyReport.StepOutcome.restoreError()`: when a rebind fails and restoring the previous binding
  fails too, the restore's own error. `null` otherwise; `message` and `restored` are unchanged.
  The earlier constructors stay. A record pattern that lists every `StepOutcome` component needs
  the new one.

### Fixed: back-channel logout resolves the clock skew as ID tokens do

- `verifyLogoutToken` now uses 60 seconds when `oidcClockSkew` was never set (it used 0), and 0 for a
  negative value (it applied the negative value, which refused fresh logout tokens). Larger values
  stay clamped to 60 seconds.

## [1.8.0] - 2026-12-28

### Fixed: a key-exchange group the TLS stack does not name reads `"unknown"` (CONTRACT §6.2 rule 5)

- **Upgrade note:** after a call, `GrpcAuthzClient.negotiatedKeyExchangeGroup()` on Netty's
  JDK-provider fallback now returns `"unknown"` instead of an empty `Optional`. Empty means that
  there was no connection yet.

### Fixed: a tenant given as a UUID is sent as `tenant_id` (CONTRACT §5.1)

- A client built with a tenant UUID sent it as `tenant_slug`, so the password sign-in failed with
  "login failed". The password and OPAQUE sign-in, OPAQUE registration, passkey sign-in and
  password reset now send `tenant_id` for a UUID. A slug is sent as before.

### Added

- `opaque.OpaqueEnrollment.toManagementModel()` gives the type `CreateUserRequest.opaque` takes.

- Manifests (contract 1.75, RS-1): one role on several resources for one user, group or service
  account.
- Key exchange (contract 1.75, PQ-1): where the JDK supports them (JDK 27), REST and AMQP also
  offer `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` after `X25519MLKEM768`. gRPC does not
  (its BoringSSL lacks both). `preferStrongestKex` is not offered.
- `SsfReceiverConfig.MAX_IAT_AHEAD`, `SsfReceiverConfig.Builder.clock` / `clock()`,
  `MemoryReplayStore(Clock)`.
- `NonceStore.release(nonce)`.
- `LocalVerificationPolicy.expectedAudiences`, `acceptAnyTenantAudience`, `acceptPermissionTokens`,
  `withExpectedAudiences`, `withAcceptAnyTenantAudience`, `withAcceptPermissionTokens`,
  `requireAudienceDecision`; the two Spring properties; `JwksVerifier.permissions(claims)`;
  `AxiamAuthentication.permissions()`. `RptPermission` is `Serializable`.

- Vendor the final contract 1.75; client_ip and registration-token revocation

- step-up, proof choice and link offers (contract 1.75)

- Verify the v2 signature (H-131, CA-08)

- One role on several scopes in a manifest (RS-1)

- Offer SecP256r1MLKEM768 and SecP384r1MLKEM1024 where the JDK supports them (PQ-1)

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3 rule 1)

- A role manifest no longer carries an empty `tenant_scope` the server holds as an absent one, which
  would reach every tenant: the plan is refused before any write. The read models keep `[]` as sent
  instead of turning it into `null`.
- A `401` on the OPAQUE login start no longer refreshes the session held and replays the start.

### Fixed: a sign-in sends nothing of the previous session (CONTRACT §9 rule 10)

- A sign-in request, the start of an OPAQUE login included, no longer carries the previous session's
  access or refresh cookie, CSRF cookie or header, or bearer. The federation binding cookie is still
  sent.
- An MFA challenge or pending MFA setup answered after a logout, a close or a later sign-in is now
  an `AuthError`.

### Fixed: `loginOpaque` surfaces the pending MFA setup (§23.2)

- **Upgrade note:** a `403 mfa_setup_required` from the OPAQUE login is now the same
  `mfaSetupRequired()` result `login` returns, not an `AuthzError`. Check it before treating a
  result as signed in, as for `login`.

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3)

- **Upgrade note:** `assignToUser`, `assignToGroup` and `assignToServiceAccount` with
  `tenantScope = List.of()` now throw `ValidationError` and send nothing. Before, the field was left
  out, which assigns the role for every tenant it reaches. Pass `null` for that. The three request
  records no longer turn an empty list into `null`.

### Added: the rest of contract 1.75

- `tokenExchange(..., clientIp)`: the end user's address as your backend saw it, sent as
  `axiam_client_ip` (§15.2 rule 11). It is a statement, not evidence. A default method on
  `OidcOperations`, so implementations of your own still compile.
- `client.oauth2Clients().revokeRegistrationToken` ends an initial access token that was not used
  (`ConflictError` for a used one), and `RegistrationTokenResponse.revokedAt`.
- `AccountLockReport.previousStatus`. After an unlock, do not assume the account is `Active`.
- `managesAccounts` on federation configurations and `allowedClientIds` and `singleUse` in the token
  exchange block; a server up to 1.7.1 does not send them and they read as `false`, `[]`, `false`.
- **Source:** generated records that gained components (among them `CreateFederationConfigRequest`,
  `TokenExchangeTrustRequest`, `FederationConfigResponse`, `TokenExchangeTrustResponse`,
  `AccountLockReport`, `RegistrationTokenResponse`, `UpdateWebhookRequest`, `WebhookResponse`) have
  new canonical constructors. Code that calls one positionally must add the new arguments; builders
  are unaffected.
- Vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` are the final 1.75
  (207 operations).

### Documentation

- The directory attribute mapped to `external_id` must be one users cannot write; `restartRequired`
  can be `true` beside a number; only AXIAM's own `404` counts as a removed assignment; a transport
  of your own with a named reply queue needs `AXIAM__AMQP__AUTHZ_REPLY_QUEUES`.

### Changed: only a confirmed logout is success (CONTRACT §9 rule 9, contract 1.75)

- **Upgrade note:** `logout()` now throws when the refresh it needs is refused with `401` (before:
  it returned), and for any answer of the logout other than `204`. The client is cleared either way.
  After an exception, do not tell the person that they are signed out.
- A refresh already running that fails, a `401` included, no longer ends the call: the logout is
  sent once with the access token held.

### Changed: the webhook signature header is read as the contract says (CONTRACT §13.3)

- An element without `=` is a key with an empty value, so a bare `t` or `v2` counts; only spaces and
  tabs are removed around keys and values. The 40 shared vectors pass.
- The README deduplication example answers `503` for a delivery still in progress.

### Added: `MyProviderLinks.managed()` (CONTRACT §38 rule 19)

- `true` when a provider manages the account's links; `false` when the server does not send it.

### Fixed: errors of the linking operations

- A link offer description with a configuration id that is not a UUID is a `NetworkError`, not an
  `IllegalArgumentException`.
- A `404` of a linking call keeps the server's `error`, `reason_code` and `message`.

### Added: provider linking, step-up and link offers (CONTRACT §38, contract 1.75)

- `startProviderLinkStepUp`, `completeProviderLinkStepUp` (`ProviderLinkStepUp`),
  `startProviderLinkWithProof`, `unlinkProviderWithProof`, `startNativeProviderLink`
  (`ProviderNativeLinkStart`), `linkProviderIdTokenWithProof`, `LinkProof` with
  `LinkProof.password` and `LinkProof.stepUpToken`; each operation has an `Async` twin.
- `getProviderLinkOffer` (`ProviderLinkOffer`), `declineProviderLinkOffer`,
  `acceptProviderLinkOffer`, each with an `Async` twin.
- `AuthzError.errorCode()`, `reasonCode()`, `serverMessage()`, `linkOffer()`; `AuthError.errorCode()`,
  `reasonCode()`, `serverMessage()`.
- **Source:** the records `MyProviderLinks` (`stepUp`, `firstPassword`) and `LinkedProvider`
  (`canStepUp`) have new components. The old constructors stay; code that destructures them with a
  record pattern must name the new components.
- Each new operation is sent once; a `401` starts no refresh.

### Fixed: a provider-link write without a password is not sent again

- `completeProviderLink` (and any §38 write whose body had no `current_password`) was refreshed and
  re-sent after a `401`. No §38 write is now.

### Fixed: a manifest `apply` treats a `404` on an unassign as removed

- AXIAM 1.8.0 or later answers `404` when a role is unassigned on a scope the subject does not hold it on.
  `manifest().apply` counts that as removed, for a remove and for the first half of an `inherit`
  change, and goes on; other errors are reported as before. A direct `roles().unassignFrom*` call
  still throws `NotFoundError`.
- Only AXIAM's own `404` counts: the body must be a JSON object whose `error` is `not_found`. A
  proxy's or ingress's `404` (HTML or empty) fails the step, as before the change.
  `NotFoundError.errorCode()` carries the body's `error` member.
- When a change of `inherit` finds the old assignment already gone and the new assignment then
  fails, the failure says that the subject holds no such binding.

### Security: webhook signature v2 (CONTRACT §13, contract 1.75)

- The new `AxiamWebhooks.verify(secret, header, body, WebhookVerifyOptions)` checks the `v2`
  signature, which covers the delivery id and the event type. With a `v2` present and both headers
  given, a wrong `v2` is refused whatever `v1` says.
- New: `WebhookVerifyOptions` (`deliveryId`, `eventType`, `requireV2`, off by default, `tolerance`,
  `clock`), `SignatureVersion`, `WebhookEvent.deliveryId()` and `signatureVersion()`. Existing
  `verify` overloads check `v1` only.
- **Source:** the record `WebhookEvent` has two new components. The 3-argument constructor stays;
  code that destructures it with a record pattern must name them.
- **Behaviour changes:** a header without `v1` is no longer refused when it has a `v2` that can be
  checked; `t` must be digits only; a stale delivery is reported as stale before its signature is
  checked.
- Deduplicate on webhook plus `deliveryId()` from a `v2` result only, keep it at least 24 hours,
  claim it atomically with a short lease, extend that to at least 24 hours after the work
  succeeded, and release it on failure.
- After `v1` the event type is the body's `event` member, which AXIAM's user events do not have, so
  `type()` is `null` for them. Do not read `X-Axiam-Event` in its place: `v1` does not sign it.
- Upgrade order: the server, then the SDK, pass the two headers, then switch `requireV2` on.

### Upgrade notes

- `logout()` after `authenticateDevice()` sends nothing and succeeds: it discards the device token,
  which names no session at the server. Before, it sent the token and threw on the `401`.
- A sign-in that sets no access cookie now throws `AuthError`; before, it returned success and left
  the client without a session. Check that no proxy strips `Set-Cookie`.
- The calls listed under Security now throw `AuthError` on a `401` where the SDK used to refresh and
  send them again. Call `refresh()` and repeat them yourself, with a new code where one is needed.
- A `307`/`308`, `408` or `503` with `Retry-After: 0` answer to a write or a sign-in now surfaces as
  an error; the transport no longer repeats the request. Point the client at the address that does
  not redirect.
- A sign-in that completes after a later-started one has signed in now throws `AuthError`.
- `deviceLogin`, `devicePoll`, `cibaAwait` and `cibaPoll` are abandoned with `AuthError` when the
  client signs in or out while they run, also when they were started without a session. Start the
  grant again. A device grant used to sign another party in needs its own `AxiamClient`.
- `oidcExchange` throws `AuthError` (reason `id_token_missing`) when a nonce is expected or the
  answer's scope contains `openid` and there is no `id_token`. AXIAM always sends one.
- A gRPC check made without an access token (before signing in, or when your token supplier
  returns `null`) fails locally with `UNAUTHENTICATED` and is not sent, also with a client
  certificate. Sign in, or call `authenticateDevice()`, first.
- A manifest with two resources of one name under one parent is refused when it is built, before
  any request. Merge them into one spec.
- A time claim (`exp`, `nbf`, `iat`, a permission entry's `exp`) must be a number from 0 to
  253402300799; `null`, a string or anything else is refused. A fraction is accepted on every path,
  SSF included (`exp` rounds down, `nbf` and `iat` up). AXIAM sends whole seconds.
- Manifest `plan` and `apply` refuse, before writing anything, a resource for which the server holds
  two resources of that name under that parent. Before, the first one listed was taken. Rename or
  remove the duplicate.
- A manifest with two roles, groups, users or service accounts of one name (username) under
  different keys is refused by `plan` and `apply` before any request. Merge them into one spec.
- An ID token without a non-empty string `sub` is refused (`invalid_signature`), as is a logout
  token whose `sub` or `sid`, where present, is not a non-empty string. AXIAM mints neither.
- An expected-audience list with a blank member (for example `",axiam:user"`, or a YAML entry whose
  variable is unset) now counts as not configured, so the guard does not start. Fill in or remove it.
- Spring default chain: `POST /logout` authenticated by the `axiam_access` cookie now needs Spring
  Security's CSRF token. A Bearer request does not.
- **Spring: the AXIAM identity is no longer remembered by the HTTP session.** A request
  authenticated by `AxiamAuthenticationFilter` has that identity for that request only. Send the
  token (`Authorization: Bearer` or the `axiam_access` cookie) on every request; a request that
  carries only the session cookie is the session's own login, or anonymous.
- **`manifest().apply` now removes role assignments.** For each subject and role a manifest names,
  the scopes listed are the complete list: an assignment of that role on a scope the manifest does
  not list is unassigned (`Change.REMOVE`). Before, it was left alone or, for a moved binding,
  replaced. Run `plan` first. Moving a role, or giving one a second scope, **needs AXIAM
  1.8.0 or later**; against an older server the move that the previous release could make
  now fails with `409` and changes nothing.
- A manifest binding moved to another resource plans as `CREATE` and `REMOVE`, no longer `UPDATE`
  (now only an `inherit` change). `ManagementPlan.Change` gains `REMOVE`, which breaks an exhaustive
  `switch` over it.
- **SSF:** a SET whose `iat` is older than the replay window (seven days by default) or more than
  300 s ahead of the receiver's clock is refused as `invalid_request`. Keep the clock synchronized.
  A custom `ReplayStore` is now asked to remember a `jti` for the window plus 600 s.
- **A guard now needs an audience, or says it accepts any.** `AxiamAuthenticationFilter` refuses to
  be constructed (a Spring context fails to start), and `JwksVerifier.verifyAccessToken` and
  `verifySenderConstrained` throw a `ValidationError`, unless exactly one of these is set: the
  expected audience (`axiam.expected-audience`, usually `axiam:user` or `axiam:m2m`; a
  comma-separated value or a YAML list) or `axiam.accept-any-tenant-audience=true`. Before, a
  guard with no audience admitted a token issued for any service of the tenant.
- **Permission tokens (RPTs) are refused by default.** A resource server that accepted them,
  including a UMA resource server that challenges with tickets, sets
  `axiam.accept-permission-tokens=true` (`withAcceptPermissionTokens()`) as well as its audience.
  An admitted RPT grants no role or scope.
- Source changes: `LocalVerificationPolicy` has five components (the three-argument constructor and
  `expectedAudience()` remain; record patterns change), and
  `AxiamAutoConfiguration.axiamAuthenticationFilter` takes two more arguments and an `Environment`
  in place of the audience string.
- An access token with no `sub`, or a `sub` that is empty or not a string, is now refused.
- An empty AMQP signing key now fails `AmqpConsumer.consume` and `ReactorServeOptions.build()`
  with a `ValidationError`; `Hmac.verify`, `ReactorProtocol.verifyEvent` and `signedReply` throw it
  too (they returned `false`, or threw `IllegalArgumentException`). Set the tenant's AMQP subkey.
- A requeued AMQP message now reaches the handler again. Make the handler idempotent, and drop a
  message that can never succeed with `ErrDrop`, which is not requeued.

### Changed

- Bump the minor-patch group with 2 updates

- Generated conformance cases assert that no error is raised

- re-vendor CONTRACT.md (1.75, §5.2.3 rule 1 clarified)

- Test, docs: contract 1.75 final review points

- Name the server version as AXIAM 1.8.0 or later

- Document OneShotRequestBody's overrides

- Run the session matrix rows a gRPC call can produce

- Sign in as a service account for decisions, check once

- The clock skew ceiling is 60 s, not 300 s

- Make the UMA pair run, note AMQP redelivery

### Fixed

- Spring example: `axiam.tenant-id` is a UUID (with a slug every real token got `401`), and CSRF
  protection is no longer switched off for the whole application, only excused for Bearer requests.
- Spring OIDC callback: with a client built from a tenant slug that never signed in, the code
  exchange failed with `401` after the user had signed in. The new `axiam.oidc.tenant-id`
  (`Options.withTenantId`, and a `tenantId` component on the record) names the tenant; without any
  tenant UUID the login route now answers `500 configuration_error` before redirecting.
- Spring: with `axiam.oidc.enabled=true` and an application `AxiamClient` bean under its own name,
  the context no longer fails to start with `NoUniqueBeanDefinitionException`.
  (`axiamAuthorizationWebMvcConfigurer` takes one more argument.)

- Report a group without a name as "unknown"

- Send a tenant UUID as tenant_id, and convert an enrolment for user requests

- Review findings (sign-in 401, carried empty tenant scope)

- A sign-in sends nothing of the previous session; refuse an empty tenant scope

- Read the signature header by the contract's rules; 40 vectors (contract 1.75)

- Only a 204 logout is success; MyProviderLinks.managed; linking errors

- Count only AXIAM's own 404 as removed; review fixes

- Treat a 404 on unassign as removed (S2-R6)

- Let a public client revoke a token with its client id alone

- Follow no redirect for a request other than GET or HEAD

- Logout of a device token discards it and sends nothing

- Fail a sign-in answered without an access cookie

- Send a management call carrying current_password once

- Do not replay a request that presented a one-time proof

- Do not follow up a write on 307, 308, 408 or 503 Retry-After 0

- Order sign-ins by start, bind polls and the principal tenant to their session

- Refuse a code exchange answered without the ID token it asked for

- Do not send a gRPC call that has no access token

- Refuse a manifest naming one resource twice under one parent

- Send a write or a single-use credential to the server at most once

- Do not join a refresh that has already settled

- Never re-send a refresh or a logout on a fresh connection

- Refuse a manifest resource the server holds twice under one parent

- Keep the released signatures of the MVC and OIDC bean methods

- Stop retries and multi-request operations at a session change

- Bound sign-in, refresh and logout by a total deadline

- A cancelled caller does not abort the shared refresh

- End the session at the server on logout, and clear before sending

- Commit a sign-in in one step and only for the session that asked

- Hold requests, logout and refresh to the session they belong to

- Narrow settled refresh reuse and keep replay entries for the whole window

- Guard only the identity the AXIAM filter verified

- Refuse require_access for an empty subject

- Refuse a logout token or SET that is not yet valid

- A late refresh does not bring a session back

- Tenant UUID and CSRF protection in the Spring example (L7)

- Send the tenant from the Spring callback handler

- Hold every judged time claim to one numeric range

- Refuse two manifest specs with one natural name

- Require a non-empty string sub in ID and logout tokens

- Start with OIDC login and an application-named AxiamClient (L5)

- Keep the AMQP nonce when only the acknowledgement fails (L4)

- Treat an audience list with a blank member as unset (L2)

- Require CSRF protection on a cookie-only logout

- Keep the token identity out of the HTTP session (M2)

- Read a YAML list for axiam.expected-audience

- Refuse a token whose time claims are out of range

- Refuse an out-of-range DPoP iat with the SDK's own error

- Refuse a SET older than the replay window or dated ahead (H-116)

- Take the signature algorithm from the key, not only from the header (CA-07)

- Guards need an audience decision and refuse permission tokens by default (H-059)

- Spend AMQP nonces on handled messages only, refuse empty keys and subjects (H-058)

- Refuse a NUL in an OPAQUE password before the C call (H-054)

- Keep CSRF protection in the default Spring chain (H-079)

### Security

- `revoke` works for a public client: with no secret configured it sends `client_id` alone instead
  of failing before the request (contract 12.1 rule 4).
- No redirect is followed for any request other than `GET` or `HEAD`, the authorization checks and
  a `301`, `302` or `303` answer included.
- A sign-in answered `200` without a live `axiam_access` cookie (SSO and WebAuthn completions
  included) fails with `AuthError` and leaves the previous session as it was.
- A management call carrying `current_password` (`users.update`, `deleteMfaMethod`, `resetMfa`,
  `federation.oidcAuthorize`) is no longer refreshed and re-sent after a `401`, so one wrong password
  is counted once by the lockout.
- A `401` to a request that carried a one-time token, code or proof (`mfaConfirm`, `mfaSetupEnroll`,
  `webauthnRegisterFinish`, `webauthnAuthenticateStart`, `completeProviderLink`, `verifyEmail`,
  `passwordResetContext`, `confirmPasswordReset`) is not refreshed and replayed, as was already the
  case for a request carrying `current_password`.
- A write, sign-in or single-use credential is also not sent again when the answer is `307`, `308`,
  `408`, or `503` with `Retry-After: 0`; the answer reaches the caller as an error. Reads behave as
  before.
- A `401` or gRPC `UNAUTHENTICATED` that arrives for a token already replaced by a refresh is
  replayed with the current token; no second refresh is made (contract 9 rule 6(d)).
- Sign-ins are ordered by when they started: an older one that finishes late no longer replaces a
  newer session.
- A device or CIBA poll belongs to the session it was started in; after a sign-in or logout nothing
  more is sent and no answer is returned.
- The tenant remembered for `opaqueEnrollmentForSelf` ends with its session: after a logout, or a
  sign-in that names no user, no record is sealed for the previous user's tenant.
- A code exchange answered without the ID token it asked for is refused and its tokens are
  dropped (OIDC Core 3.1.3.3). A refresh is not affected.
- gRPC: a call with no access token is no longer sent.
- No request that changes state or spends a single-use credential is re-sent by the HTTP transport
  after a dropped pooled connection (contract 34.2 P11): every sign-in, code and grant exchange,
  account operation and write. Reads behave as before, and a `401` is still refreshed and replayed.
  **Upgrade note:** where the connection drops after the request was written, the caller now gets
  `NetworkError` instead of a silent second attempt; whether the server acted is unknown, so check
  before repeating a write.
- A refresh that has settled, but whose slot is not yet freed, no longer answers an explicit
  `refresh()` or a `401` that refused the current token (contract 9 rule 6(d)).
- The transport no longer re-sends a refresh or a logout on a fresh connection when the pooled one
  drops: a single-use refresh token sent twice reads as theft.
- A request belongs to the session it was sent under: a `401` (gRPC `UNAUTHENTICATED`) handled after a login, logout or close is neither refreshed nor replayed (contract 9 rule 8).
- `logout()` and `close()` clear every cookie at every path, the CSRF token and any adopted token, whatever the server answers; afterwards an authenticated call fails with `AuthError` before it is sent (contract 9 rule 9).
- Automatic refresh still works once the access cookie has expired out of the cookie jar.
- A settled refresh result is handed only to a caller that still holds the token it replaced; anyone else refreshes anew (contract 9 rule 6(d)).
- A sign-in of any kind becomes the session in one step, once its response has been read: cookies,
  CSRF token, principal scope and decision memo change together. A response that cannot be read, or
  an MFA challenge, leaves the earlier session as it was, and a sign-in overtaken by `logout()` or
  `close()` signs nothing in and throws `AuthError`.
- A response that arrives after the session changed stores no cookie and no CSRF token, and a refresh
  made for an earlier session is not sent.
- A refused `login()` while signed in is no longer refreshed and sent a second time (it counted twice
  toward lockout), and a decision asked under one session is not remembered for the next.
- `logout()` clears the client before it sends, so a slow or late answer cannot touch what signs in
  next. When the access token has expired, or the logout is answered `401`, it refreshes once for
  that purpose alone and logs out with the new token, so the session ends at the server; a refused
  refresh means it already has. A refresh already in flight is waited for, not repeated. Before, an
  expired access cookie made `logout()` throw and left the server session alive.
- A refresh of an earlier session that fails gives its callers `AuthError`, as a successful one does.
- Interrupting the thread that happened to start a refresh no longer aborts it for every caller
  waiting on it; the refresh runs on a thread of its own.
- Sign-in, refresh, logout and authz calls now have a whole-call deadline (the connect, read and
  write timeouts together, unless a call timeout is set), so a body that trickles in cannot hold a
  caller and everyone waiting on it for ever.
- A retry, and an operation of several requests (`listAll`, manifest `plan`/`apply`), sends nothing
  more once a login, logout or close has happened; the caller gets `AuthError`. A device-grant or
  CIBA loop sends nothing after `close()`.
- A management call made after the access cookie expired is sent and refreshed instead of failing
  with "no active session".
- A replay entry outlasts the window it guards: an AMQP or reactor nonce is still known at the last instant its message is accepted, and a DPoP `jti` is kept 5 s beyond its `iat` window.
- Spring: the `@AxiamRequire*` annotations accept only the identity `AxiamAuthenticationFilter` verified. Before, any authenticated `Authentication` passed, and `@AxiamRequireAccess` sent its name as `subject_id`. **Upgrade:** put the filter in front of every annotated route.
- `@AxiamRequireAccess` with an authentication whose name is empty answers `401` without asking
  the server.
- A logout token or security event token whose `nbf` is in the future beyond the clock tolerance
  (at most 60 s, and 300 s) is refused.
- A refresh still in flight when the client logs in, logs out or is closed no longer restores the
  earlier session's tokens, cookies or CSRF token; the callers waiting on it get `AuthError`
  (CONTRACT.md §9 rule 8).
- AMQP consumer: a failed acknowledgement after a successful handler released the message's nonce,
  so the redelivery ran the handler a second time. The nonce is now kept.
- Spring default chain: another site could log a user out with `POST /logout`, because the
  `axiam_access` cookie exempted the request from CSRF protection and `LogoutFilter` runs before the
  AXIAM filter's double-submit check. Only a Bearer token exempts that path now.
- Spring filter (#160): a token's identity is set on a new `SecurityContext`, not on the one the
  HTTP session holds. Before, it replaced the application's own login in the session, stayed there
  after the token had expired or been revoked, and was visible to parallel requests of the session.
- A token whose `exp`, `nbf` or `iat` is too large to be a time is refused. A huge `nbf` wrapped
  into the past and the token was admitted.
- A DPoP proof with an out-of-range `iat` is refused with an `AuthError`; it raised a
  `java.time.DateTimeException`.
- The SSF receiver accepted a captured SET again once the replay window had forgotten it (H-116).
- The algorithm now comes from the key as well as from the fixed list on every path (§12.4 rule 1,
  contract 1.75): the SSF receiver no longer uses a JWKS key that declares another `alg` (CA-07),
  and the token verifier no longer selects an Ed448 key. A JWKS with keys of other types keeps
  working. A key whose `alg` is present and is not `"EdDSA"` (`null` included, which was read as
  absent) verifies nothing on any path.
- Route guards admitted any same-tenant audience when none was configured (H-059), and accepted a
  permission token as a full sign-in.
- A message the AMQP consumer requeued after a handler failure was discarded on redelivery as a
  replay; its nonce is now released before the requeue (H-058).
- The token verifier requires `sub` to be a non-empty string (§10.1 rule 13).
- An empty AMQP signing key is refused at construction and in the public primitives, and an empty
  webhook secret fails as `WebhookVerificationException` instead of `IllegalArgumentException`.

- The zero-config Spring `SecurityFilterChain` no longer disables CSRF protection for the whole
  application (H-079). Requests carrying `Authorization: Bearer` or the `axiam_access` cookie are
  exempt as before (§3a covers them); any other request, such as one authenticated by the
  application's own session, now needs Spring Security's CSRF token on state-changing methods, and
  `/logout` answers `POST` only. Applications that define their own `SecurityFilterChain` are
  unaffected.
- OPAQUE: a password containing a NUL character is refused with a `NetworkError` before the native
  call, instead of being cut at the NUL by the C ABI (H-054).

## [1.7.1] - 2026-12-22

### Changed

- Monthly dependency refresh (2026-12): RabbitMQ `amqp-client` 5.39.0 (was 5.38.0). JDK support window unchanged.

- Monthly dependency and toolchain update (2026-12)

## [1.7.0] - 2026-12-21

### Added

- **Contract 1.74 (CONTRACT §34.18, §38).** `CONTRACT.md`, `openapi.json`, `management-registry.json`
  re-vendored (206 operations). New `users` operations: `listLockReports`, `getLockReport`,
  `resolveLockReport`, `inviteProviderLink` with their models (open enums). New on `AxiamClient`
  (§38): `listMyProviderLinks`, `startProviderLink`, `completeProviderLink`, `unlinkProvider` and
  `linkProviderIdToken` (+ `Async` twins), result types `MyProviderLinks`, `LinkedProvider`,
  `LinkableProvider`, `ProviderLinkStart`, `ProviderLinkResult`. Optional `currentPassword`
  (`Sensitive`) on `mfaConfirm`, `webauthnRegisterFinish`, `users().deleteMfaMethod` and
  `users().resetMfa`; such a request is not re-sent by the §9 guard after a 401.

- Implement contract 1.74 — provider linking, lock reports, role sources, step-up

- TLS 1.3 minimum on every transport (contract 1.73, §6.3); fix Sonar findings

### Changed

- **Source-breaking (1.74):** `users().listRoles` returns `List<UserRoleAssignment>` (was
  `List<RoleAssignment>`; adds `source`, `groupId`, `groupName`). `OidcAuthorizeRequest` gains
  `currentPassword` and `state` becomes optional (the server ignores it), so its canonical
  constructor changed; `OidcAuthorizeResponse` gains `state` and `OidcCallbackResponse` gains
  `externalAccount`. `UpdateUserRequest` gains `currentPassword`. `deleteMfaMethod` / `resetMfa`
  keep their old arity and gain an overload with `Sensitive currentPassword`; a request without one
  now carries no body and no `Content-Type` (every body-less write omits `Content-Type`).
- Contract 1.74 §34.18 (h): a refused sign-in for account status is the uniform `401`
  "invalid credentials"; do not infer an account's status from a sign-in error.
- **Contract 1.73 (CONTRACT §6.3, §34.17): TLS 1.3 minimum on every transport.** REST, the JWKS
  fetch, gRPC and the `ReactorConnections` AMQP factory offer TLS 1.3 only, set on the SDK's own
  `SSLContext`/`HttpClient`/Netty `SslContext` (never a JVM property), with no opt-out. **Breaking**
  for a deployment with a TLS 1.2-only hop (load balancer, ingress, AMQP broker) between the SDK and
  AXIAM: that hop now fails the handshake. `CONTRACT.md` re-vendored at 1.73.
- Contract 1.72: re-vendored `CONTRACT.md`. §12.8 now binds the Go SDK's login glue; no new rule, no
  new operation.

- Bump the minor-patch group with 5 updates

- Bump org.springframework.boot:spring-boot-starter-parent

- Share sso-start body builder and reuse TlsSupport.keyManagers

- Leave generated code out of duplication detection

- Import coverage into SonarQube analysis

- Add SonarQube Cloud analysis with secretless (OIDC) authentication

- re-sync CONTRACT.md to 1.72 (SB-05)

- sigstore.skip is flipped only by the publish job (O-4)

- The PR signing gate checks PGP only (O-4, SB-26 follow-up)

### Fixed

- Spring auto-configuration: the §11 interceptor's `WebMvcConfigurer` takes the `axiamClient` bean
  by name when `axiam.oidc.enabled=true` also registers `axiamOidcClient`, instead of failing
  startup on two `AxiamClient` candidates; a single consumer-defined client of any name still works.
- `JwksVerifier`'s test seam `awaitInFlightForTesting` no longer swallows a thread interrupt.

- Drop dead null checks on OkHttp 5 response bodies

- wave-7 review follow-ups (SB-31, N26/N27)

- Load the OPAQUE library by absolute path (SB-31, N26/N27)

- Pin attestation verification to the release workflow and tag (SB-26 review, N11)

- Exact signer identity; no keyless signing on pull requests (SB-26, N11)

- Resolve origin/main unambiguously in the tag-on-main gate (SB-23, N9)

### Security

- **The OPAQUE library is never handed to JNA by bare or relative name on macOS or
  Windows (SB-31, audit lead N26).** With no override set, the loader called
  `Native.load("axiam_opaque_ffi")`, whose fallback is a leaf-name `dlopen` /
  `LoadLibrary`, and the JVM's default `java.library.path` on both platforms includes
  `.` — so the working directory could supply the image that later receives the
  password. On macOS and Windows `-Daxiam.opaque.library` or `AXIAM_OPAQUE_LIBRARY` is
  now required; without it OPAQUE reports unavailable. Linux keeps the base name, whose
  search reads the working directory only through an empty or relative `LD_LIBRARY_PATH`
  element (refused, see below) or a relative `jna.library.path` / `DT_RUNPATH` (the deployer's).
- **The override must be an absolute path** on every platform (on Windows,
  drive-qualified or UNC). A relative value was resolved against the working
  directory; it is now refused and OPAQUE reports unavailable.
- **Linux: an `LD_LIBRARY_PATH` with an empty or relative element is refused** when no
  override is set (wave-7 review): the loader reads such an element as the working
  directory, so the base name could find a planted library. OPAQUE then reports
  unavailable, naming the override.
- **An override that is not an existing absolute file is never handed to JNA** (wave-7
  review): JNA keeps searching after an absolute path fails, extracting a classpath
  resource of the same relative name, which can resolve against the working directory.
- **Windows:** JNA's `open-flags` is set to `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
  LOAD_LIBRARY_SEARCH_DEFAULT_DIRS` so the DLL's own dependencies are not resolved from
  the working directory.
- **Upgrade note (macOS, Windows):** a library found only on `java.library.path` or
  the system search is no longer loaded; set the property or variable to its absolute
  path.

## [1.6.0] - 2026-12-16

### Changed

- Wait for Central validation, skip coordinates already published

## [1.5.7] - 2026-12-15

### Changed

- re-sync CONTRACT.md, openapi.json and the management registry

- Bump com.nimbusds:nimbus-jose-jwt

## [1.5.6] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.5.

## [1.5.5] - 2026-12-10

### Changed

- Use setup-java's server-*-env-var inputs in the publish job

## [1.5.1] - 2026-12-07

### Added

- **Contract 1.70 (CONTRACT §6.2): post-quantum key exchange.** Every TLS transport offers
  `X25519MLKEM768` first where its stack can, with X25519, P-256 and P-384 kept as fallbacks and
  the hybrid group never required. REST, the JWKS fetch and the `ReactorConnections` broker
  connection configure their own JSSE contexts per socket and engine (JDK 27, and JDK 25 updates
  carrying the backport); gRPC sets the group list on its own Netty BoringSSL context (any JDK). No
  system or security property, default context or provider is touched. New capability query
  `AxiamClient.postQuantumKexAvailable()` (`PostQuantumKexAvailability(rest, grpc, amqp)`), plus
  per-transport `GrpcAuthzClient`, `AuthClientInterceptor` and `ReactorConnections` variants, and
  `GrpcAuthzClient.negotiatedKeyExchangeGroup()`. Tested against a local Go TLS server that accepts
  only the hybrid group or only X25519; CI installs Go for the test job.

- Conform to contract 1.70 (§6.2 post-quantum key exchange)

### Changed

- Bump com.nimbusds:nimbus-jose-jwt

- re-sync CONTRACT.md at 1.71 and claim contract 1.71

- re-sync CONTRACT.md with all eleven §6.2 posture rows

## [1.5.0] - 2026-12-06

### Added

- **Contract 1.71 (CONTRACT §34.15): ECDSA P-384 and P-521 keys.** `CONTRACT.md`, `openapi.json`
  and `management-registry.json` are re-vendored from `ilpanich/axiam` commit `656b055`, and
  `KeyAlgorithm` is regenerated with `ECDSA_P384` (`"EcdsaP384"`) and `ECDSA_P521`
  (`"EcdsaP521"`). It stays an open enumeration: an unrecognised `key_algorithm` on a
  `Certificate`, `CaCertificate` or either generated form decodes as `UNKNOWN` without failing
  the response, and a request carrying `UNKNOWN` is refused locally (R-22). A PEM PKCS#8 P-384 or
  P-521 key works as a §6.1 client identity on REST, gRPC and AMQP. A P-521 *server* chain is
  verified on REST, AMQP and the JWKS fetch but not on gRPC, whose BoringSSL engine does not offer
  `ecdsa_secp521r1_sha512` (recorded in the README). Use `EcdsaP384` for a `Server` certificate a
  browser will validate. Contract 1.70 (§6.2), also in the vendored `CONTRACT.md`, is not
  implemented by this change.

- Conform to contract 1.71 (§34.15 ECDSA P-384 and P-521 keys)

### Changed

- Generate the §34.15 ECDSA test PKI at test time

## [1.4.2] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.1.

## [1.4.1] - 2026-12-05

### Changed

- Wait for the key to vacate before resubmitting

- Bump the minor-patch group with 4 updates

## [1.4.0] - 2026-11-28

### Security

Security release (security audit 2026-11-14; contract 1.68). **Three behaviour changes need
attention before you upgrade: the login glue's browser binding and `returnTo` rule (C7, C6), and
`@AxiamRequireRole` (N15). See "Migration" below.** CONTRACT.md, openapi.json and
management-registry.json are re-vendored from contract 1.68, and the generated management models
are regenerated (`AuditLogEntry`).

- **C7: the "Login with AXIAM" Spring glue binds the callback to the browser that started the login
  (CONTRACT §12.8 rule 1).** `AxiamOidcLoginRoutes` sets a random `__Host-axiam_oidc_bind` cookie at
  login and stores its SHA-256 on the state entry; the callback consumes the entry, then refuses
  (the uniform `401`, no code exchange, no success hook) unless the presented cookie matches, and
  clears the cookie on every response. Before this, an attacker who began a login and stopped before
  the callback could have a victim's browser complete it (login CSRF).
- **C6: `returnTo` is honoured only as a same-origin relative path** (§12.8 rule 3), checked when
  stored and again before redirecting. An absolute URL, `//host`, a backslash form and a control
  character are never followed.
- **N15: `@AxiamRequireRole` no longer authorizes on OAuth2 scopes.** It reads only the token's
  `roles` claim and answers 403 when the claim is absent (CONTRACT §11.2 rule 11). Before this a
  user whose token carried a scope named like a role passed that role's guard, and a real role
  holder whose token lacked the scope was refused.
- **N14: the access-token guard refuses tokens that are not access tokens** (§10.1 rules 10-12):
  a `typ` header other than `at+jwt`, any `purpose` claim, and a token with no `kid` (the
  single-key fallback in the JWKS lookup is gone). Found in the Rust SDK; all three were
  reproduced here against the previous code.
- **C2 (parity): the AMQP consumer's handler receives the bytes the HMAC covered.** The handler used to
  get the received body, which can say something the signature does not: a body with a repeated key,
  or with content after the JSON object, verified while a first-wins reader of the delivered bytes saw
  an unsigned value. Such bodies are now nacked, and the handler gets the verified canonical bytes.
  (The Go regression test, forged keys followed by the signed values under case-variant keys, is
  ported and passes on the previous code too: this SDK's HMAC covers keys case-sensitively, so that
  exact forgery was not possible here.)
- **Unknown-`kid` JWKS refetch cooldown (C5):** `JwksVerifier` now allows at most one JWKS refetch
  per 60 seconds per verifier for an unknown `kid`; the previous code refetched for every forged
  token.

### Added

- `io.axiam.sdk.amqp.AuthzRequester` (N2, D-9): an AMQP authorization requester. It publishes a
  signed `AuthzRequest` with a private exclusive reply queue and accepts only the server's signed
  response (CONTRACT §8 "Signed authorization responses"): verified with the tenant subkey over the
  received bytes, bound to its own `tenant_id`, `correlation_id` and `nonce`; an unsigned response is
  always discarded. All four contract test vectors pass.
- `@AxiamRequireScope` (§11.1 `require_scope`): a local check of the token's `scope` claim.
- `AxiamAuthentication`: the identity the filter sets, exposing `roles()` (`null` when the token has
  no usable `roles` claim, empty when it is `[]`) and `scopes()`.
- `AxiamOidcLoginRoutes.Options.withSuccessHandler(...)`: a success hook that also receives the
  consumed state entry and the callback `ServerRequest` (§12.8 rule 2).
  `Options.withAllowReturnTo(...)`: an optional predicate that may widen the `returnTo` rule.
- `OidcStateEntry.bindingDigest()` and `withBindingDigest(...)`.
- The login route reads an optional `returnTo` query parameter (it was documented but never read).

### Changed

- **Source-incompatible change to a released API (contract 1.69, D-9; axiam#883).** The untyped
  `AmqpConsumer.consume(channel, queue, signingKey, handler, logger[, skew])` overloads, released in 1.3.0 and
  1.3.1, are removed: a consumer must be configured with the one signed type it consumes and its own tenant,
  `AmqpConsumer.consume(channel, queue, EventType.AUTHZ_REQUEST, tenantId, signingKey, handler, logger[, skew])`
  (or `EventType.AUDIT_EVENT`). Migration: add `EventType.<your type>` and your tenant id after `queue`; an
  application that consumed both types runs two consumers. `Hmac.verify(key, body)` is kept but deprecated (it
  accepts either layout); use the new `Hmac.verify(key, body, EventType)`.
- **Contract 1.69 §8 and §12.4 (D-8, D-9, D-10; axiam#883).** (A) Every discard now logs exactly one warning with `timestamp`,
  `exchange`, `routing_key`, `tenant_id` (the consumer's own) and `reason` (`malformed`, `unsigned`,
  `signature`, `key_version`, `stale`, `replay`) in the normative order of rule 4, and never a signature,
  nonce, key or body. (B) The consumer checks the layout of its configured type only: another signed type's
  genuine message is `malformed` at step 2c, before the HMAC, even with a changed signature digit; a verified
  body that does not decode (ill-typed member, `issued_at` not RFC 3339, `nonce` not a UUID) is `malformed`
  before the `key_version`, `stale` and `replay` gates, and the nonce is recorded only after all of them pass.
  (C) A BOM-prefixed body (or any non-`{` first byte) is `malformed` and never stripped, and no body, however
  hostile, escapes the event consumer or the requester. (D) `JwksVerifier` treats a `200` whose JWKS holds no
  key (`{"keys":[]}`) as a failed refresh: the held keys stay and the age anchor does not move, so they verify
  until TTL + 300 s and not after. The remaining stale-if-error behaviour already conformed and is pinned by
  `JwksVerifierStaleBoundTest`. The JWKS fetch now runs detached from the caller on one total deadline (4 s, DNS to
  last byte; `java.net.http.HttpClient`), is single-flight, never makes a verification with a usable held set
  wait, counts every failure toward the 60 s window, and treats only a `200` as success. The body is read through a
  bounded handler (at most 50 KiB, counted in bytes; a larger body, or a larger `Content-Length`, is refused and the
  connection closed). **Behaviour change:** the JWKS request no longer follows HTTP redirects (`Redirect.NEVER`);
  the system `ProxySelector` and `Authenticator` still apply.
- Monthly dependency refresh (2026-11): `amqp-client` 5.38.0; the optional/provided Spring integration now compiles against Spring Framework 7.1.0 and Spring Boot 4.2.0 (`spring-webmvc`, `spring-boot-starter-security`; `spring-test` in tests); the Spring Boot example moves to `spring-boot-starter-parent` 4.2.0. Java support unchanged (21 floor, 25 LTS, 27 newest).

- The Spring authentication filter publishes `ROLE_<name>` for each `roles` entry and
  `SCOPE_<scope>` for each `scope` entry. The bare scope authorities (`users:read`) are gone.
- The AMQP consumer passes the handler the verified canonical bytes (compact JSON in wire order,
  `hmac_signature` removed), not the delivery body.
- `Hmac.verify` is stricter: a repeated key or trailing content makes a body fail verification.

- re-vendor CONTRACT.md 1.69 (§9 rule 7: oidc_refresh single-flight per tenant and token)

- Assert the per-verifier client lifecycle through the HttpClient API (#140)

- re-vendor CONTRACT.md after the server merged ilpanich/axiam#893

- re-vendor CONTRACT.md 1.69 (typed consume, BOM refusal, bounded JWKS stale-if-error; axiam#883)

- re-vendor CONTRACT.md 1.69 wire-form clarification (axiam#883)

- re-vendor CONTRACT.md, openapi.json and the management registry

- Bump the minor-patch group with 4 updates

- Bump org.springframework.boot:spring-boot-starter-parent

- Bump actions/setup-java from 6.2.0 to 6.3.0

- Mint example access tokens with typ at+jwt (SA-24)

- Monthly dependency and toolchain update (2026-11)

### Removed

- The AMQP authz requester no longer offers an opt-out for unsigned responses
  (`Options.withAllowUnsignedResponses()` and `Decision.unsigned()`, added earlier in 1.4.0 and never
  released): no AXIAM server sends one to a reply queue, so the option could admit only a forged
  response (CONTRACT 1.69 §8, server #881). The requester requires a 1.68 server; against an older
  one every check times out (JAV-R1-5). The README says so. `Options` is now
  `(logger, timeout, clock, executor)`.
- `RefreshGuard.runExclusive` (public in `io.axiam.sdk.internal` in 1.3.1, never part of the supported
  API) is removed: since #142 the `oidc_refresh` single-flight no longer uses it, and nothing else did.

### Fixed

- **The JWKS fetch ignored `customCa` (#140).** `JwksVerifier` fetched keys through a JVM-wide static
  `HttpClient` built at class load, so a private CA configured on `AxiamClient` reached REST and gRPC
  but not local verification, which failed closed, and the proxy selector and authenticator were frozen
  at first load. Each verifier now builds its own client: `AxiamClient` (including its OIDC
  `jwks_uri` verifiers) and the Spring auto-configuration pass `customCa` to it, the proxy settings are
  read at construction, and the §6.1 client identity is presented only to a JWKS on the same origin as
  the base URL. Hostname and certificate verification are unchanged; no public input accepts a TLS
  context. New optional Spring property `axiam.custom-ca-path` (PEM file) feeds the auto-configured
  filter and clients; the `@Bean` methods `axiamAuthenticationFilter`, `axiamClient` and
  `axiamOidcClient` each gained a trailing `String customCaPath` parameter.
  Each verifier's HTTP client is built on its first fetch, and `JwksVerifier` is now `AutoCloseable`:
  `AxiamClient.close()` releases the clients (and their threads) of its verifiers, a rebound handle's
  `close()` only those of its own OIDC verifiers, and a fetch after close fails closed.

- **JAV-R1-1 (security): `LoginResult.user().roles()` no longer carries OAuth2 scopes.** It was the
  `scope` claim split on whitespace, so a token whose scope was named `admin` gave a user for whom
  `roles().contains("admin")` was true (N15 one layer up from the Spring guard). `AxiamUser.roles` and
  `SessionState.Claims.roles` now come from the `roles` claim only (a JSON array of strings; empty when
  absent or malformed), as CONTRACT §10 requires. The test that pinned the old mapping is rewritten.
- **JAV-R1-2 / GLUE-R1-1: a `returnTo` that `java.net.URI` rejects no longer turns a successful
  sign-in into a 500.** The callback now writes the `Location` header itself as the percent-encoded form
  of the destination (existing `%XX` kept, any other `%` becomes `%25`, a lone surrogate becomes U+FFFD,
  `\` kept, pure ASCII so CR/LF never reach the header), for the stored `returnTo` and for
  `successRedirect` (login-glue Decision 7). The binding cookie is cleared on that response.
- **GLUE-R1-5: the binding cookie is cleared when the success hook, the state store or anything else
  throws in the callback.** The callback answers a generic `500` (the exception is logged by class, never
  echoed) with the clearing `Set-Cookie`, instead of propagating a bare exception.
- **N4: an `allowReturnTo` predicate that throws an `Error` accepts nothing** (it only caught
  `RuntimeException`); `VirtualMachineError` still propagates.
- **N1: `MemoryOidcStateStore` is bounded** (`DEFAULT_MAX_ENTRIES` = 10 000, or the new two-argument
  constructor); at the bound the entry closest to expiry is evicted.
- **GLUE-R1-4:** a test pins that a refusal with another browser's cookie consumes the state.
- **JAV-R1-3 (D-4): the unknown-`kid` cooldown (CONTRACT §12.4 rule 2) also holds on a cold cache and
  when the JWKS endpoint fails.** It was skipped whenever the cache was cold, so during a JWKS outage
  every presented token cost one outbound request. A failed fetch now counts toward the 60 s window, and
  a cold cache costs one fetch, not nimbus's load-plus-retry pair. The contract's conformance test (fifty
  unknown `kid`s in one window cause at most one fetch; a rotated key is accepted after one fetch) is
  added; two tests that expected the two-fetch behaviour are rewritten to the one-fetch rule.
- **JAV-R1-4 / #883: the `AuthzRequester` discard log carries the security-event context** (CONTRACT §8
  consumer obligation 4): `timestamp`, `exchange`, `routing_key` (the reply queue), `tenant_id` (the
  requester's own) and `reason` (`malformed`, `unsigned`, `signature`, `tenant`, `unknown_request`), on
  every discard path, never a signature, nonce, key or body value.
- **JAV-R1-6: `AuthzRequester` completes the futures it returns off the RabbitMQ consumer thread**, on
  `Options.withExecutor(...)` or a requester-owned daemon pool. A continuation that blocks, such as a
  second `check` inside `checkAsync(...).thenApply(...)`, no longer stalls the reply queue until timeout.
  Documented on `checkAsync` and in the README.
- **#882 (the AMQP event consumer verifies over the received bytes).** `Hmac` re-serialized the parsed
  body, so a genuine message whose encoding differs from serde_json's (a lower-case `\u001f` escape, a
  float such as `1e21`, a non-ASCII value) failed verification. It now cuts the trailing
  `,"hmac_signature":"<64 hex>"` member from the received bytes and verifies and delivers those; a
  signature that is not the last member, is `null` or is not a string is refused.
- **Contract 1.69 §8 alignment (axiam#882, axiam#883).** The AMQP event consumer now performs the
  step-2c layout check: after cutting the signature, the canonical bytes' top-level member names must be
  exactly an `AuthzRequest`'s or an `AuditEventMessage`'s declared members in declaration order (optional
  members present in place or absent, nothing else), else the message is nacked without requeue and the
  handler never runs. A validly signed `AuthzResponse`, cache-invalidation-shaped or reordered message can
  no longer pass for an event. The requester's discard order is now the normative one: a response missing
  or mistyping `correlation_id`, `tenant_id` or `nonce` is `malformed` before the HMAC is tried (it was
  `signature`), and an answer arriving after `close()` is nacked without requeue, not decoded, and raises
  no event. Tests feed the reference vectors' `wire_json` and pin the producer's `AuthzRequest` bytes
  against it.
- **JAV-R1-8: `OidcStateEntry.toString()` no longer prints `bindingDigest`** (nor the verifier).
- **#880: back-channel logout tokens carry a `kid` from contract 1.69.** `verifyLogoutToken` already
  selected by `kid` and refused a kid-less token; tests now use a server-shaped token (header exactly
  `alg`, `typ: logout+jwt`, `kid`) against a two-key JWKS, and pin that §10.1 rules 10 and 11 stay off the
  logout and ID-token paths.

- **Review round 1.** The JWKS verifier now keeps the last good key set past its TTL when a refresh
  fails (stale-if-error) and throttles only the network call: one failed fetch near the TTL no longer
  refuses every token for a window, and a verifier that never loaded reports "JWKS unavailable". The stale
  set is trusted for at most 600 s (`JWKS_TTL` + `JWKS_MAX_STALE`, 300 s each); past that the verifier
  fails closed, so a key removed upstream cannot keep verifying through an outage. Past the TTL a cached
  kid is verified without taking the refresh lock unless a fetch is due. The
  login callback also clears the binding cookie when a hook throws an `Error`, and
  `MemoryOidcStateStore` evicts and sweeps in O(1) (insertion-ordered).

- **The REST client trusted only the first certificate of a `customCa` bundle (#141).**
  `AxiamClient`'s trust manager parsed the bundle with `generateCertificate`, so a server under the
  second CA of a bundle (a root plus an intermediate, or two roots during a CA rotation) was refused
  over REST while the JWKS fetch accepted it. REST and JWKS now load the bundle through one shared
  parser (`TlsSupport.customCaStore`) that trusts every certificate and refuses an empty or non-PEM
  bundle with a message that never echoes the content. The system roots are still trusted alongside
  the bundle, and chain and hostname verification are unchanged. The gRPC transport had the same
  first-certificate defect and now uses the same parser. An unparsable bundle's error names the parser
  exception's class, never its message or the bundle's content.

- **`oidcRefresh` with a different refresh token could receive another grant's token set (#142).**
  The `oidc_refresh` single-flight was one slot per client, so a call for token B made while token A's
  refresh was in flight joined it and returned A's tokens (B was never sent). It is now keyed per refresh
  token and effective tenant (CONTRACT §9): the key is a SHA-256 digest of the tenant, resolved once
  and normalised to lower-case hyphenated UUID form, plus the token; the raw token is never a key. Callers
  with the same token and tenant still share one wire call (an omitted tenant and an explicit default are
  one flight, and `scope` is not part of the key); a different token or tenant gets its own call and result.
  A slot is removed once vacated. An unresolvable tenant now fails with `AuthError` before any discovery
  fetch or token call. `oidcRefresh` no longer holds the cookie-session refresh lock across its wire call,
  so refreshes of different tokens run concurrently. Each flight now owns its outcome: a caller that
  joined a flight gets that flight's result even if a later flight of the same token has started, and an
  `Error` thrown during the refresh reaches every caller instead of leaving them waiting. A caller arriving
  after the outcome is published but before the slot is removed joins it without a second call.
  `oidcRefreshAsync` no longer runs on the common `ForkJoinPool`: it joins or starts the flight on the
  calling thread and returns a future, and only the one wire call runs, on a daemon thread the client
  owns and shuts down on `close()`. Before, async callers beyond the pool's size could each send the same
  single-use token, ending the session, and could starve refreshes of other tokens.
  A closed client's `oidcRefresh` fails with `NetworkError` before any request, as `oidcRefreshAsync`
  does. `RefreshGuard.runExclusive` is removed (see Removed). Every `actingTenant(...)` /
  `clearActingTenant()` handle now shares its session's `oidc_refresh` flights and refresh thread, so the
  same token and resolved tenant from two handles at once is one wire call (before, each handle had its
  own flights and the second call replayed the token); different tenants remain separate flights. The
  refresh thread is shut down when the primary handle closes; a closed rebound handle's
  `oidcRefreshAsync` fails as a closed client.

- Refuse oidc_refresh on a closed client before any request (#142)

- Share the oidc_refresh flights across tenant-rebound handles (#142)

- Give each oidc_refresh flight its own outcome and keep async callers off the common pool (#142)

- Key the oidc_refresh single-flight per refresh token (#142)

- Trust every certificate of a customCa bundle (#141)

- Trust every certificate of a customCa bundle on REST (#141)

- Release the per-verifier HTTP client on close (#140)

- Honour customCa in the JWKS fetch, per-verifier client (#140)

- OI-36 review round 2 (axiam#883)

- OI-36 review round 1 (axiam#883)

- Typed consume, discard event fields, BOM refusal, bounded JWKS stale-if-error (OI-36, #883)

- layout-only authz response case, refuse a leading BOM (OI-14 alignment, round 1)

- Align with contract 1.69 §8 (OI-14 alignment, axiam#882, axiam#883)

- Publish the JWKS and its load time as one holder (OI wave B, round 3)

- Bound the JWKS stale-if-error window, lock-free stale fast path (OI wave B, round 2)

- JWKS stale-if-error, callback Error handling, Decision 7 rows (OI wave B, round 1)

- follow-up review findings, contract 1.69 re-vendor (OI-14, #133, axiam#880, axiam#881, axiam#882, axiam#883)

- Bound login glue, access-token rules, roles claim, verified AMQP bytes, refetch window, authz requester (SA-24, C7/N14/N15/C2/C5/N2)

### Migration

1. **`@AxiamRequireRole` (N15).** Add the `roles` scope to every client that needs it: add `roles` to
   the scope you request (`axiam.oidc.scope`, `oidcBegin`, device, CIBA, client credentials) and ask
   an administrator to add `roles` to the client's registered scopes. This needs a server that issues
   the `roles` claim (AXIAM 1.67 or later). Without it every `@AxiamRequireRole` answers 403.
   Replace scope-based authority rules (`hasAuthority("users:read")`) with
   `hasAuthority("SCOPE_users:read")` or `@AxiamRequireScope("users:read")`.
2. **Login glue (C7, C6).** A custom `OidcStateStore` must persist `OidcStateEntry.bindingDigest()`
   unchanged, or every sign-in is refused. Sign-ins in flight across the upgrade fail once and restart.
   Your `redirect_uri` must be served over HTTPS (or be plain-HTTP loopback in development) or the
   browser drops the `__Host-` cookie and every callback fails closed. An application that relied on
   `returnTo` carrying an absolute URL must supply `Options.withAllowReturnTo(...)`.
3. **Access tokens (N14).** The guard refuses a `typ: JWT` access token, which is what servers older than
   1.67 issue; upgrade the server first (or let holders refresh). Tests that mint access tokens with
   `typ: JWT` should use `at+jwt`.
4. **AMQP handlers (C2).** Read the delivered bytes as JSON as before; they no longer include
   `hmac_signature` and are no longer byte-identical to the delivery body.

## [1.3.1] - 2026-11-11

### Changed

- Bump com.google.guava:guava

- Bump actions/setup-java from 6.1.0 to 6.2.0

## [1.3.0] - 2026-11-08

### Changed

- Maintenance release — no notable changes since v1.2.5.

## [1.2.5] - 2026-11-06

### Changed

- re-vendor openapi.json and the management registry (axiam 1.2.3)

## [1.2.2] - 2026-11-04

### Added

- **Contract 1.66** (CONTRACT.md, `openapi.json` 1.2.0 and `management-registry.json` re-vendored byte for
  byte from `ilpanich/axiam` `5f9d079`; `proto/` unchanged; spec digest
  `sha256:09419a6e…4656e`). **No API change**: the regenerated management surface is identical. Contract
  1.66 binds a federated sign-in to the client that started it (§12.1 rule 12b): `ssoStart`,
  `ssoStartOauth2` and the SAML login answer with the `__Host-axiam_fed_bind` cookie and the completions refuse
  with `401` without it, so the start and the completion of one sign-in must go through the same
  `AxiamClient` (one §4 cookie jar). The optional `reauthenticate` input (§12.1 rule 12c) is not exposed.
- Test `ssoStartBindingCookieIsPresentedOnCompleteFromSameClientOnly` (§12.1 rule 12b): the
  `Set-Cookie: axiam_fed_bind=…` of an `ssoStart` response is presented on the following `ssoComplete`
  from the same client and absent from a second client's. It passes against the existing §4 jar; no code
  change was needed.
- **Contract 1.65** (CONTRACT.md, `openapi.json` 1.2.0 and `management-registry.json` re-vendored byte for
  byte from `ilpanich/axiam` `76d35d9`; `proto/` unchanged).
- **Native sign-in with a provider ID token (§37).**
  `AxiamClient.loginWithProviderIdToken(provider, idToken, nonce, scopes, resource, tenantId, configuration)`
  (plus shorter overloads and `loginWithProviderIdTokenAsync`): one `POST /oauth2/token` with
  `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`, returning the ordinary `OidcTokenSet`.
  The raw nonce is sent byte for byte, `provider` verbatim, no `openid` is added, the call is never
  retried, and neither the provider ID token nor the raw nonce is logged or kept. The result is not adopted
  as the client's credential (as `loginClientCredentials`).
- **`AxiamClient.nativeNonce()` and `io.axiam.sdk.oidc.ProviderNonce`** (§37.4): a network-free pair of a
  wrapped raw nonce (32 CSPRNG bytes, unpadded base64url) and its lower-case-hex SHA-256 for the provider's SDK.
- **`idp_hint`** on `oidcBegin` (new five-argument overload, emitted once as `axiam_idp_hint`) and on
  `oidcPar` (new seven-argument overload and async twin, pushed in the body and never in the redirect)
  (§12.1, §26.2 rule 8). Empty and over-256-byte values are refused with a `ValidationError`.
- Tests: all thirteen of §37.9, the five `idp_hint` tests, and the §9 confirmation that `400 invalid_grant`
  on `oidcRefresh` is one wire call shared by every waiter of a burst.
- Tests `parIdpHintFromBeginUrlPushed` and `parIdpHintArgumentWins` (§26.6).

- Native sign-in with a provider ID token and idp_hint (contract 1.65 §37)

### Changed

- **Server floor:** federation-config admin calls (`federation.create_config`, `get_config`, `list_configs`, `update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**: `FederationConfigResponse.native_login` is required from 1.2.0, and a response from an older server fails to decode (a Jackson `MismatchedInputException`).
- **Contract 1.65 amendments (CONTRACT.md re-vendored from `ilpanich/axiam` `d93976b`):** `oidcPar` and `oidcParAsync` now push the `axiam_idp_hint` the `oidcBegin` URL carries when their own `idpHint` is `null`; a set `idpHint` wins and exactly one value is pushed (§26.2 rule 8, D-N36). Previously `oidcBegin(…, "x")` followed by `oidcPar(…)` pushed no hint.
- **Regenerated management members:** `default_idp` on `CreateOAuth2ClientRequest`,
  `UpdateOAuth2ClientRequest` and `OAuth2ClientResponse`; `refresh_reuse_response` on `SecuritySettings`,
  `SetOrgSettings` and `TenantSettingsOverride` (with the new `OAuth2Policy` and `RefreshReuseResponse`);
  `native_login` on the federation-config bodies (with the new `NativeLoginTrustRequest` and
  `NativeLoginTrustResponse`). These are record components, so a caller using a record's canonical
  constructor (rather than its builder) must add the new argument.
- A `429` with a well-formed OAuth2 error body now carries the server's `Retry-After` in
  `OAuthProtocolError.retryAfterSeconds()` wherever `ErrorMapper.fromOAuth2ErrorAtAnyStatus` is used.
- **Behaviour note (server side):** a replayed refresh token now ends the session by default
  (`oauth2.refresh_reuse_response = revoke_session`): the replay is still `400 invalid_grant`, and the session
  and every refresh token under it are revoked, the successor included. `invalid_grant` on `oidcRefresh`
  means the session is over; `oidcRefresh`'s single-flight guard is what keeps this SDK from causing it, and
  refreshing the same token from two places is a defect.

- re-vendor CONTRACT.md 1.66 as amended at ilpanich/axiam 5f9d079

- re-sync contract 1.66 and openapi.json; confirm the federated sign-in cookie binding (§12.1 rule 12b)

- re-vendor openapi.json and the management registry (logout/reset-mfa 500, D-N44)

- re-vendor openapi.json and the management registry (end_session 500, D-N42)

- re-vendor contract 1.65, openapi 1.2.0 and the management registry

### Fixed

- **No redirect from an `/oauth2/*` POST (C165-23, C165-25; §12.1 rule 3).** Every `/oauth2/*` form POST (`oidcExchange`, `oidcRefresh`, client credentials, PAR, introspect, revoke, token exchange, device authorization, and the device and CIBA polls) now rides a redirect-free client, so a `307`/`308` can no longer replay a `refresh_token` or `client_secret` to another host; a `3xx` is a `NetworkError`, and it is decided by the status before the body, so a `3xx` carrying `{"error":…}` is no longer an `OAuthProtocolError`.

- Contract 1.65 review sweep 2 (C165-23, C165-25)

- Contract 1.65 review findings (C165-04, C165-11)

## [1.1.3] - 2026-10-29

### Changed

- **JDK 27 is now a CI-run runtime, and `SupportedVersions.NEWEST_TESTED_JAVA` is `27`** (was `25`).
  JDK 27 has been GA since 2026-09-15 (Eclipse Temurin 27 since 2026-10-01). The gating matrix is
  now JDK 21, 25 and 27: the floor, the newest LTS and the newest GA release. `maven.compiler.release`
  stays 21 on every leg. `VersionPolicyTest` now accepts a newest-LTS leg between the two ends,
  and only an LTS there.
- **The Java floor stays at 21.** It is an LTS with years of vendor support left, and no dependency
  requires more. Nothing changes for consumers on 21.
- **Dependencies and build plugins:** protoc `3.25.8` -> `3.25.9`, aligned with the `protobuf-java`
  that `grpc-protobuf` 1.85.1 resolves; `protoc-gen-grpc-java` `1.82.0` -> `1.85.1`, aligned with
  the grpc-java runtime; `jacoco-maven-plugin` `0.8.15` -> `0.8.16`. Every other dependency and plugin
  is already on its newest release in its line.

- Run the suite on JDK 27, the newest GA release

- Bump protoc, protoc-gen-grpc-java and jacoco

- Bump the minor-patch group with 14 updates

- Bump the minor-patch group

- Bump actions/setup-python from 7.0.0 to 7.1.0

- Bump dev.sigstore:sigstore-maven-plugin

### Fixed

- Pin guava 33.7.2-android for CVE-2026-102554

## [1.1.2] - 2026-10-23

Contract 1.64 (the AXIAM 1.1.2 release) and the 1.63 conformance follow-ups (#120).
`CONTRACT.md`, `openapi.json` and `management-registry.json` are re-vendored byte for byte from
`ilpanich/axiam` commit `356a6da` (platform PR #793 merge; `CONTRACT.md` is byte-identical to `b3f8687`, the 1.64 amendments of
2026-10-23); `proto/` is unchanged and no operation is added (202 across 29
namespaces; the generator's output is unchanged but for one doc line). **Patch bump:** nothing here
is source-breaking (the only API additions are `OAuthProtocolError.retryAfterSeconds()`, a
three-argument constructor and the public `ErrorMapper.fromDevicePollResponse`; the `Retry.Pacer`
interface and a `StatusRetry.run` overload live in the non-API `io.axiam.sdk.internal` package), so the minor is not bumped.

### Fixed

- **The §16 retry inside a CIBA poll never sends past the `cibaAwait` deadline either (§33.7 rule 5,
  §34.2 P10, §33.8 test 7; C164-43).** `cibaAwait` hands `cibaRedeem` a pacer on its clock and its
  `received_at + expires_in` deadline, as the device loop does; a bare `cibaPoll` is unchanged.
- **The §16 retry inside a device poll never sends past the `expires_in` deadline (§14.2 rule 4;
  C164-36).** `deviceLogin` hands the poll its deadline and clock; before each in-poll retry the
  full wait (jittered backoff, floored at `Retry-After`) is checked, a retry that would reach the
  deadline is not sent, and the loop reports `expired_token`. The waits are slept on the injected
  clock. A bare `devicePoll` keeps the unbounded §16 behaviour.
- **The device and CIBA polls no longer ride OkHttp's silent replay of a dropped POST (§16.1;
  C164-39).** They use a client with `retryOnConnectionFailure(false)`, so the §16 runner alone
  counts attempts: three drops end in the `NetworkError` after three requests, not a fourth that
  succeeds.
- **The replay after a reactive 401 refresh carries the rotated `X-CSRF-Token` (§9 rule 1, §3;
  C164-26).** OkHttp builds the replay below the application interceptors, so `AuthAuthenticator`
  now sets the session's stored token on a state-changing request that carried one; before, AXIAM's
  CSRF middleware answered the replay `403`.
- **A single `devicePoll` is retried within the attempt on a `5xx` or a transport failure (§14.2
  rule 6, §16.2; C164-25)**, at most three attempts and never on a `429`, which is the loop's
  rule-9 wait. With retry disabled it is sent once.
- **A huge `Retry-After` on a poll reaches the typed `expired_token` (C164-30)**; the value is
  clamped to a day, so `Instant` arithmetic no longer overflows.
- **A `429 rate_limit_exceeded` on a device-code poll is waited out (§14.2 rule 9, §14.6, contract
  1.64).** `deviceLogin` no longer takes it for a transport failure: it waits `Retry-After` (a
  minimum, capped at the `expires_in` deadline), counts the wait as one interval, does not raise the
  interval for it, and polls again. A single `devicePoll` raises `OAuthProtocolError` with
  `error() == "rate_limit_exceeded"`, and `retryAfterSeconds()` carries the header (`0` when absent).
- **A stated `UNKNOWN` `termination_action` / `service_type` is refused at manifest validation
  (C163-20)**, before any request, as a stated unknown segment `kind` is, instead of failing at
  `apply`.
- **The refusal at `plan` of an unknown profile enumeration quotes the raw value (C163-10;
  contract 1.64 (c) allows it).** The list-profiles read keeps each item's raw `termination_action`
  and `service_type`; the message quotes it, control characters replaced and capped at 64
  characters, and says the value is unknown when the read carried none.

### Changed

- **`devicePoll` on a `429` now throws `OAuthProtocolError` (`rate_limit_exceeded`, §14.2 rule 9
  since contract 1.63) instead of `NetworkError`** (C164-22). A caller catching `NetworkError`
  around `devicePoll` sees the change; it is not source-breaking, so the patch bump stands. The
  status decides, not the body (contract 1.64, amended; C164-04): any `429`, a bodiless one and a
  `429 {"error":"slow_down"}` included, is `rate_limit_exceeded` carrying its `Retry-After`, and in
  `deviceLogin` only a `400 slow_down` raises the interval. A `5xx` stays a transport failure
  whatever its body (rule 6; tested with `500 {"error":"server_error"}`).
- Tests (C164-45, C164-48): the deadline checks of both polls are pinned to the jittered backoff
  (an injected jitter source, a bare `500` at deadline − 100 ms), to the strict boundary (a retry
  due exactly at the deadline is not sent; `expires_in` 30 for the device loop) and to the
  P10 case for CIBA; `Retry.withRetry(…, Pacer)` is package-private.
- Tests (C164-38, C164-41): two `500`s then `200`, three `500`s (the cap is pinned: a cap of 5 fails),
  two transport failures then `200`, three transport failures, retry disabled, the CIBA poll's
  drops, and both deadline cases of C164-36 on the recorded clock; the deadline tests run under a
  preemptive timeout, so a regression fails instead of hanging.
- `deviceLogin` measures the `expires_in` deadline on a clock, so the time a poll takes counts
  (C164-05); the §14.6 tests use a recorded clock instead of wall-clock sleeps (C164-11).
- Tests (C163-08, C163-09): the login mock returns `axiam_csrf` and `X-CSRF-Token`, and no
  `/oauth2/*` request carries a `Cookie` or CSRF token, with `management().users().create(..)` as
  the control; `NetworkManifestTest` gains `NoChange` (no PUT) and `service_type` at `apply`.
- Documentation (C163-18): the README's source-breaking list names `ScimTargetResponse.updatedAtRaw`,
  its Javadoc cites §31.3 rule 4 (contract 1.63), and the README states contract 1.64.

## [1.1.1] - 2026-10-21

### Added

- Contract 1.63 re-sync and 1.62 conformance follow-ups (1.2.0)

### Changed

- re-vendor contract 1.63 final from AXIAM d919ba0cc

- Bump actions/setup-java from 6.0.1 to 6.1.0

- Bump the minor-patch group with 5 updates

- Bump org.sonatype.central:central-publishing-maven-plugin

### Fixed

- Make custom-CA composite an X509ExtendedTrustManager

## [1.1.1] — contract 1.63 detail (recorded as 1.2.0 before release) - 2026-10-20

This entry was written as `1.2.0` and shipped as **1.1.1** (above); no `1.2.0` was ever published.

Contract 1.63 (the AXIAM 1.1.1 release) and the 1.62 conformance follow-ups (#115). `CONTRACT.md`,
`openapi.json` and `management-registry.json` are re-vendored byte for byte from `ilpanich/axiam`
commit `d919ba0cc` (spec digest `sha256:443c9d39…8098`; `proto/` is unchanged; no operation is
added, 202 across 29 namespaces). The minor bump records one source-breaking change.

### Source-breaking changes

- **`ScimTargetResponse` keeps the server's own `updated_at` string (§31.3 rule 4, contract
  1.63; C162-10).** The record component is now `String updatedAtRaw`, bound to the wire name
  `updated_at`, and `updatedAt()` is a derived accessor returning the parsed `OffsetDateTime`, so
  callers of `target.updatedAt()` compile unchanged, as for `SsfStream`. *Migration:* only code that
  calls the canonical constructor changes (pass the string).

### Fixed

- **No session cookie and no `X-CSRF-Token` on any `/oauth2/*` request (§6.1 rule 11, §12.1 rule 3,
  §14.6, contract 1.63).** The bearer was already withheld; the cookie jar is now withheld and the
  stored CSRF token not echoed on the device-authorization, device-poll and token requests (and
  every other `/oauth2/*` call), whatever session the client holds.
- **`ReplacementBodies.from(ScimTargetResponse)` sends the response's own `updated_at` string** as
  `expected_updated_at` instead of re-rendering the instant (C162-10).
- **An unknown `termination_action` / `service_type` carried from the read is refused at `plan`
  (§27.6.2 item 4; C162-07).** A manifest that changes another member of a network profile and
  does not state the unknown one now fails `plan` (and so `apply`) with a `ValidationError` naming
  the member, before any request, instead of failing midway through `apply` with `NetworkError`.
  Stating the member is the way out.

### Notes

- `DeviceAuthorizationRequest.client_id` is now optional in the spec; this SDK builds the form by
  hand and models no such type, so nothing changes. It generates no DPoP proof (§21.7.4 n/a), and
  ships no helper that builds or signs an `AuditEventMessage` (consumer only), so the §8 local
  refusal of `tenants.` / `gdpr.` actions has no place here.

## [1.1.0] - 2026-10-16

Contract 1.62 (accompanying the AXIAM 1.1.0 release), which carries contract 1.61 with it: release
1.0.1 was never tagged, so what its section recorded ships here, in one release. `CONTRACT.md`
is re-vendored byte for byte from `ilpanich/axiam` commit `d25413506`, and `openapi.json` and
`management-registry.json` from commit `e8722b668` (spec digest `sha256:7c3a5091…c8a1`; the
`claude/release-1.1.0` plan branch; `proto/` is unchanged), and the §27
surface is regenerated: **202 operations across 29 namespaces** (was 190 across 28), the new one
being `network`. The contract is additive and clarifying on the wire; the source-breaking changes
are named below. The artifact version is **1.1.0** (`axiam-sdk` and `axiam-bom`).

### Source-breaking changes

Wire-additive; source-breaking in the places below. Each entry says what to change.

- **The request `user_id` is a `String` (§27.11 rule 5, contract 1.62).**
  `CreateCertificateRequest.userId` and `SignCertificateCsrRequest.userId` were `UUID` (1.61, never
  tagged) and are `@Nullable String`, so a value that is not a UUID can be sent and the server's
  `400` is surfaced instead of being made unrepresentable. The canonical constructors change type
  in that component; *migration:* pass `uuid.toString()` (or the text you hold). The **response**
  `Certificate.userId` and `GeneratedCertificate.userId` stay `UUID`.
- **`SsfStream` keeps the server's own `updated_at` string (§32.2, contract 1.62).** The record
  component that held the `OffsetDateTime` is now `String updatedAtRaw`, bound to the wire name
  `updated_at`, and `updatedAt()` is a derived accessor returning the parsed `OffsetDateTime`, so
  every caller of `stream.updatedAt()` compiles unchanged. *Migration:* only code that calls
  `SsfStream`'s canonical constructor changes (pass the string).
- **`ManagementPlan.Target` gains `NETWORK_POLICY`, `NETWORK_SEGMENT` and `NETWORK_PROFILE`.** A
  `switch` over the enum with no `default` must handle them.
- **`ManagementManifest` and `ApplyReport.StepOutcome` gain a component** (`network`, and
  `reasonCode`). Both keep their previous constructors (the six-argument manifest, the two- and
  four-argument outcome), so construction compiles unchanged; a record pattern that deconstructs
  either needs the new component.
- Canonical constructors that 1.61 changed (kept from the never-tagged 1.0.1): `Certificate`,
  `GeneratedCertificate`, `CreateCertificateRequest`, `SignCertificateCsrRequest` (`userId`) and
  `SsfStreamInput` (`expectedUpdatedAt`, between `eventsRequested` and `receiverClientId`). Pass
  `null` for "not set"; builders and `ReplacementBodies.from(...)` are unaffected.

### Added

- **The `network` namespace (§36, contract 1.62).** `client.management().network()` with the
  twelve operations: `listSegments`, `createSegment`, `getSegment`, `replaceSegment`,
  `deleteSegment`, `listProfiles`, `createProfile`, `getProfile`, `replaceProfile`,
  `deleteProfile`, `getPolicy` and `replacePolicy` (and `listSegmentsAll` / `listProfilesAll`).
  Every write is conditional on the version the caller read; `deleteSegment` and `deleteProfile`
  take it as a primitive `long`, so a delete cannot be called without one. `POST
  /api/v1/network/decide` is FreeRADIUS's, not SDK work, and has no method. The `NetworkSegmentKind`,
  `RadiusTerminationAction` and `RadiusServiceType` enumerations decode a value they do not know
  and never send it.
- **`ConflictError.reasonCode()` (§36.3 rule 2, §36.4).** The `409` body's `reason_code`
  (`stale_version`, `strands_profile`, `has_children`, `site_gone`, `duplicate_name`,
  `duplicate_vlan`, `duplicate_rank`, `profile_exists`, `other`), verbatim, `null` when the server
  names none. Branch on it, never on the message.
- **`network` in the declarative layer (§27.6.2, contract 1.62).**
  `ManagementManifest.Builder.networkPolicy`, `networkSegment` and `networkProfile`
  (`ManagementManifest.NetworkSpec`, `PolicySpec`, `SegmentSpec`, `ProfileSpec`). A segment is keyed
  by site + kind (`access` or `quarantine`, the wire spelling) + name, a profile by its segment,
  the policy is a singleton; they are written in that order, after everything else. `plan` reads
  with `GET`s only and judges every stated member on the value as read (a profile's effective,
  clamped one); `filter_ids` compares as a set and is sent in the manifest's order; a stated
  `null` on `idle_timeout_secs`, `filter_id` or `service_type` is "none". A duplicate natural key,
  a repeated Filter-Id, two policies or a profile naming no segment is refused with zero wire
  calls. A `409` stops the `apply` after one request and its `reason_code` is on
  `ApplyReport.StepOutcome.reasonCode()`; a stated timeout above the tenant's cap is an `Update`
  whose `403` the server issues, reported as given. A profile's `segment_version` is the version of
  the segment write in the same `apply`. This SDK's manifest has no pruning for any namespace, so
  §27.6.2 item 6 does not apply.
- **The change-taking stream form (§32.2, contract 1.62).**
  `ReplacementBodies.ssfStream(stream, SsfStreamChanges)` (and `ssfStream(stream)`) applies the
  changes over a read, sends `events_requested` and `expected_updated_at` as read, and cuts
  `events_requested` to a lowered `events_allowed`. The plain converter
  `ReplacementBodies.from(SsfStream)` remains, and its Javadoc names the caller's duty.
- **`SsfStream.updatedAtRaw()` (§32.2, contract 1.62).** The server's own `updated_at` string, next
  to the parsed `updatedAt()`. `ReplacementBodies` sends the raw string, so a `+00:00` offset and
  nine fraction digits come back byte for byte.
- **The `updateStream` call-site documentation (§32.2, contract 1.62)** states the three meanings
  of `events_requested`, the defaults of the omitted members, and names the change-taking form.
- **The device grant authenticates its client (§14.1, §14.2, contract 1.62).** A client built with
  `oidcClientSecret(...)` sends it as `client_secret` in the form body at `deviceAuthorize` **and**
  at every `devicePoll` (never `Authorization: Basic`, for a `client_secret_basic` registration
  too); a client built with `clientCertificate(...)` presents it; a public client sends no
  credential and is not refused. The poll sends `client_id` on every poll. A `401`
  `invalid_client` is an `OAuthProtocolError`, never retried. 1.60's "must not send
  `client_secret`" is gone. This SDK has no `private_key_jwt` assertion and generates no DPoP
  proof, so those rows of §14.6 do not apply.
- **`Certificate.user_id` (§27.11 rule 5; contract 1.61).** `Certificate` and `GeneratedCertificate` carry
  `userId` (`@Nullable UUID`): `null` and an absent member both decode as "no account named" (a
  server before 1.0.1 omits it), and it is never made required, coalesced to a nil UUID or
  synthesised from `metadata` or the subject. `CreateCertificateRequest.userId` and
  `SignCertificateCsrRequest.userId` are optional and sent exactly as given; the key is omitted
  (never `null`) when the caller names no account, and the SDK does not judge the value (the
  server's `400` is surfaced verbatim).
- **`SsfStreamInput.expected_updated_at` (§32.2, §32.3 rule 4).** `expectedUpdatedAt` is the
  caller's RFC 3339 string, sent exactly as given (a `String`, like `ScimTargetInput`'s, because an
  `OffsetDateTime` is re-rendered) and omitted when unset; a `409` on `updateStream` is surfaced
  as `ConflictError` and never retried. `ReplacementBodies.from(SsfStream)` now sends the
  `events_requested` **and** the `updated_at` it read, an `events_requested` of `[]` stays `[]`
  (omitting it would widen a stream the receiver narrowed to "none"), and the `updateStream`
  call-site note states the three meanings of `events_requested` on an update. This answers
  ilpanich/axiam#631.
- `CibaPendingList.total_pending` and `truncated` (§33.3 rule 16): not modelled. No registry
  operation returns the type and this SDK generates models only for the types its operations
  carry; the route is the console's approval surface, which the SDK never drives (§33.9, the
  `ciba` tag the generator excludes).

### Changed

- Re-vendored the 1.62 corrections (`CONTRACT.md`, `openapi.json` version 1.1.0 and its digest,
  `management-registry.json`) from axiam (`CONTRACT.md` at `d25413506`; `openapi.json` and
  `management-registry.json` at `e8722b668`, spec digest `sha256:7c3a5091…c8a1`); `gen_management.py --check` is clean. Contract
  1.62 corrections (C162-05, §12.1 rule 3, §6.1 rule 11, §14.6): `AuthInterceptor` no longer attaches
  the session's or an adopted device credential as `Authorization: Bearer` to any `/oauth2/*`
  request (either issuer form), nor refreshes ahead of one, and `AuthAuthenticator` does not retry
  one with a session bearer; a credential the caller sets on that one call (the RFC 7592
  `registration_access_token`) is untouched. The README conformance statement names §36 and says
  manifest pruning is not offered in any namespace (§27.10).
- Javadoc of the regenerated models follows the 1.62 `openapi.json` descriptions (certificate
  subjects and the Ed25519 PKCS#8 note, a client's `scopes` ceiling, and the other corrected
  response texts).
- `scripts/gen_management.py` types a required integer query parameter as a primitive `long`,
  keeps the server's own string for `SsfStream.updated_at`, and types the two request `user_id`
  members as `String`; `--check` passes.
- Javadoc of the regenerated models follows the 1.61 `openapi.json` descriptions (the
  `backchannel_logout_uri` address rule, the `metadata` and `events_requested` texts).
- The README states conformance at contract 1.62, and its SemVer promise says that a contract
  record may add a member or widen a type in a minor release while a removal waits for 2.0.0.
- `ReplacementBodies.from(SsfStream)` sends `SsfStream.updatedAtRaw()` where 1.61 sent the parsed
  instant re-rendered in ISO-8601.

### Tests

- `OauthNoSessionCredentialTest`: with a device credential adopted, and in a second run with a
  password session, `deviceAuthorize`, `devicePoll`, `oidcRefresh` and `loginClientCredentials`
  carry no `Authorization` header while the next management call does; `readClientRegistration`
  still carries its explicit token.
- `NetworkManagementTest`: §36.8 tests 1 to 5 (the surface and the absent decision route, versions
  and `reason_code`, closed bodies, open decoding and pagination, errors and the single request
  of a `429` / `503`). `NetworkManifestTest`: the "Manifest, `network`" tests of §27.9.
  `Contract162ModelsTest`: §32.8 test 7, the documentation checks, an assigned `null` and the
  untyped `user_id`. `DeviceGrantClientAuthTest`: §14.6's 1.62 cases (secret in the body at both
  endpoints and on every poll, no `Authorization` header, a public client, an mTLS client over a
  real handshake, `401 invalid_client` at both endpoints).
- `Contract161ModelsTest`: §27.11 rule 5's required test (`generate` and `signCsr` send `user_id`
  as given and no key without it; a body with a UUID, one with `null` and one lacking the member
  all decode, the last two as "no account named"); §32.8 test 1's additions (`expected_updated_at`
  sent as the caller's string and absent when unset, `[]` sent as `[]` and unset absent, the
  helper sends back what it read, a `409` surfaced once).

## [1.0.0] - 2026-10-11

The first stable release. `io.github.ilpanich:axiam-sdk` 1.0.0 (with `axiam-bom` 1.0.0) is a
Java 21+ client for AXIAM over all three of its transports — REST (OkHttp), gRPC
(`GrpcAuthzClient`, from the vendored `proto/`) and AMQP (signed messages, §8, and the §22
reactor runtime) — and from this release it follows Semantic Versioning. It conforms to
**contract 1.60** (`CONTRACT.md`, `openapi.json`, `management-registry.json` and `proto/`
vendored byte for byte from axiam `8df0e11`): §1–§13 with §6.1 mTLS, §1.1 and §1.1.1, §12.7,
§14, §15, §17, §19, §20, §21 (FAPI 2.0, mTLS client credentials, §21.7 DPoP), §22, §23
(OPAQUE), §24 (WebAuthn, without the §24.6b ceremony helper a JVM cannot honestly offer), §25,
§26, §27 (the Management API: 190 operations across 28 namespaces, with the §27.6 declarative
layer), §28 and §28.12, §29, §30, §31, §32 with the §32.7 SSF receiver, §33 with §33.2 signed
requests, and §34 — every row of §34.4 that names Java. §35 is informative and has no SDK
surface.

### Breaking changes

Since `v1.0.0-beta17`. Each entry says what to change.

- **A replay store that cannot answer surfaces as `NetworkError` (§32.7 step 9; §34.2 P3, P4).**
  Whatever a `ReplayStore` throws — any `RuntimeException`, including a `SetVerificationError`
  a store has no business throwing — now reaches the caller of `SsfReceiver.verifySet` and
  `poll` as a `NetworkError`, with the store's failure named (by class) as its cause and no
  reason code; a `NetworkError`, `AuthError` or `AuthzError` the store throws itself passes
  through. *Migration:* catch `NetworkError` where you caught your store's own exception. The
  SET is no longer refused: it is not recorded, never read as `replayed`, and must be neither
  acknowledged nor refused. The default `MemoryReplayStore` cannot fail.
- **`SamlSpMetadataDraft.serviceProvider()` is a `SamlServiceProviderDraft` (§34.2 P12.9).** A
  draft lacking `acs_urls`, `display_name` or `entity_id` now decodes instead of failing inside
  Jackson; `createServiceProvider` and `updateServiceProvider` gain an overload that takes the
  draft and refuses an incomplete one locally (`ValidationError`, no request). *Migration:*
  passing `draft.serviceProvider()` straight through compiles unchanged; code that assigned it
  to a `SamlServiceProviderInput` variable must use the draft type.
- **SSF event types are strings (§32.2).** `SsfStream.eventsAllowed()`, `eventsRequested()`,
  `eventsDelivered()` and `SsfStreamInput`'s two lists are `List<String>`, and the
  `SsfEventType` enum is removed. *Migration:* use the constants in
  `io.axiam.sdk.ssf.SsfEventTypes`. An event-type URI this SDK has never seen now keeps its
  value and is sent back unchanged instead of being lost.
- **`UpdateFederationConfigRequest`: `null` clears (§27.15 note 8).** Its ten nullable members —
  `metadataUrl`, `idpSigningCertPem`, `idpMetadataSigningCertPem`, `providerSlug`,
  `authorizationEndpoint`, `tokenEndpoint`, `userinfoEndpoint`, `appleTeamId`, `appleKeyId`,
  `buttonIcon` — are `JsonNullable<String>` components, and the builder's setter for each now
  sends JSON `null` when given `null`, which clears the stored value. *Migration:* to leave a
  member unchanged, do not call its setter (calling it with `null` used to mean "unset"); code
  reading these accessors or calling the canonical constructor sees `JsonNullable`.
- **New record components on six §27 models.** `ScimTargetInput` gains `expectedUpdatedAt`,
  `CreateNotificationRuleRequest` and `NotificationRuleResponse` gain `windowMinutes`,
  `CreateFederationConfigRequest` and `FederationConfigResponse` gain `allowSha1Signatures` and
  `idpMetadataSigningCertPem`, and `UpdateNotificationRuleRequest` /
  `UpdateFederationConfigRequest` gain the same members on their builders. *Migration:* a
  positional (canonical-constructor) call gains an argument — pass `null` for "not set"; builder
  calls are unaffected.
- **`TelemetryEvent` has a sixth variant, `SsfUnjudged`.** *Migration:* an exhaustive `switch`
  over the sealed `TelemetryEvent` needs a case (or a default) for it.
- **Replacement bodies refuse a `null` required member at construction.**
  `SamlServiceProviderInput`, `SetDirectoryConfig`, `ScimTargetInput`, `SsfStreamInput`,
  `SetMtlsTrustAnchor`, `SetOrgEmailConfig` and `SetOrgSettings` throw a `NullPointerException`
  naming the member instead of sending a body the server refuses with `400`. *Migration:* build
  them from a read with `ReplacementBodies.from(...)`, or supply every required member.
- **`OAuthProtocolError.errorDescription()` may be `null`.** A body carrying only a non-empty
  `error` is an `OAuthProtocolError` (RFC 6749 §5.2). *Migration:* null-check the description
  before using it.

### Added

- **Contract 1.58 surface.** The §27 Management API regenerated at 190 operations across 28
  namespaces, now including §30 `directory`, §29 `saml`, §31 `scimTargets` and §32 `ssf`, each
  operation carrying the call-site documentation its section requires;
  `ReplacementBodies.from(...)` read-modify-write conversions for the four replacement bodies;
  `ParseSamlSpMetadata.fromUrl`/`fromXml` (both or neither is refused locally);
  `UpdateDirectoryConfig.groupBaseDn`/`groupFilter` and `SamlIdpInfo`'s credential ids keep an
  explicit `null` apart from an absent member (`JsonNullable`).
- **§28.12 RFC 7592 client configuration.** `readClientRegistration`,
  `updateClientRegistration` and `deleteClientRegistration` (with `*Async` twins) and the
  tolerant `ClientRegistration` model, whose unknown members round-trip through `extra()` and
  whose `registrationAccessToken` and `clientSecret` are `Sensitive`. The registration URI is
  used only at the configured origin, its token is the only bearer on a session-free
  transport, and update and delete are never retried.
- **§32.7 SSF receiver** (`io.axiam.sdk.ssf`): `SsfReceiver.verifySet` (the nine verification
  steps, `SetVerificationError` with a `SetFailureReason`, a pluggable replay store with a
  seven-day floor) and `poll`/`pollAsync`, whose `SsfPollResult.unjudged()` lists the SETs a
  store failure left without a verdict; `SsfEventTypes` names the event-type URIs.
- **§33 CIBA**: `cibaInitiate`, `cibaPoll`, `cibaAwait` (with `*Async` twins) and
  `cibaHandlePing`, in poll and ping modes, with the §33.2 signed request form
  (`CibaRequestSigner`: PS256, ES256, EdDSA) and `OAuthProtocolError.isAccessDenied()` /
  `isExpiredToken()`.
- **§21.3.1**: `MtlsEndpointAliases.backchannel_authentication_endpoint` (the seventh alias)
  and the four CIBA discovery members on `OidcConfiguration`; the earlier constructors are
  kept.
- **Contract 1.60 members.** `window_minutes` on the notification rules (§27.15 note 1) and
  `expected_updated_at` on `ScimTargetInput` (§31.3 rule 4) — both passed through exactly as
  given, never clamped or re-formatted (`expectedUpdatedAt` is the caller's RFC 3339 string);
  `allow_sha1_signatures` and `idp_metadata_signing_cert_pem` on the federation configuration
  models (§27.15 notes 6 and 7), sent only when set. `FederationConfigResponse.allowSha1Signatures()`
  is a `boolean` that reads `false` when a server older than 1.0.0 omits it.
- **`TelemetryEvent.SsfUnjudged` (§19.1 `ssf_unjudged`).** Emitted when `poll` returns normally
  leaving SETs unjudged, with their count and the failure category and no `jti`, so a replay
  store outage that raised nothing is still visible.
- `AxiamClient.telemetryHook()` exposes the configured hook, so the SSF receiver's poll retries
  reach it (§16.5).

- A failed key fetch counts toward the minute; ssf_unjudged telemetry (contract 1.60)

- Contract 1.60 models, re-vendored from axiam 3ed6547

- A decoded SAML SP metadata draft is not checked for required members (contract 1.60 B6)

- A replay store that cannot answer gives no verdict, as a NetworkError (contract 1.60 B1)

- CIBA initiation, polling and ping helpers, signed form (CONTRACT §33, §21.3.1)

- SSF stream management tests and the receiver helper (CONTRACT §32, §32.7)

- Directory namespace semantics and generator infrastructure (CONTRACT §30)

- RFC 7592 client configuration operations (CONTRACT §28.12)

### Changed

- **`ReplacementBodies.from(ScimTargetResponse)` carries the `updated_at` it read** as
  `expected_updated_at`, so the composed read-modify-write is refused `409` (`ConflictError`,
  never retried) when another administrator wrote the target in between (§31.3 rule 4). Pass
  `null` there to replace whatever is stored.
- **SSF key fetches (§34.2 P6).** A failed key fetch — the fill of an empty cache or the refresh
  of an expired one — now counts toward the once-a-minute limit, so a SET arriving within the
  minute after it makes no fetch and gets no verdict (`NetworkError`; in `poll` the batch
  raises, recording nothing). A successful fill is not counted, and the cache still expires
  five minutes after the fetch that filled it.
- **`ssf.poll` and a failing store.** After the first store failure in a batch the store is
  asked nothing more; the SETs already recorded are returned, the rest are unjudged.
- Event types round-trip as the strings the server sent: an unseen URI read from
  `ssf().getStream` is sent back unchanged by `updateStream` through `ReplacementBodies.from`.
- `ClientRegistration`'s list members are taken only as non-empty arrays of strings; any other
  shape stays in `extra()` exactly as read, and the update body carries what the read carried.
- `/oauth2/bc-authorize`, in both issuer forms, joins the paths whose `401` never enters the §9
  refresh guard.
- The `actorToken` documentation and README example obtain the actor token from the same
  client's `client_credentials` grant (§15.2 rule 9); an actor token issued to another client is
  surfaced unchanged as the server's `400 invalid_request`.
- Verified against contract 1.60 and pinned by tests, with no code change: an `oidcRefresh`
  response's `scope` is the token set's scope even when the server narrowed it (§12.1); a
  discovery document carrying the four revocation and introspection auth members of §21.5, and
  one without them, both decode. §32.8 helper test 8 (a two-SET batch) and §33.8 test 8 (the
  `500` with `{"error":"server_error"}`) follow the amended text.
- Where §34.2 offers a choice: P1 — the first form (the whole batch is checked and nothing is
  recorded on a failure that is no verdict), with the second form for a store that fails after
  the first record; P10 — `cibaAwait`'s deadline is anchored at the instant the initiate
  response was received (`CibaInitiateResponse.receivedAt`). `SsfPollResult` keeps its
  three-list constructor beside the new four-list one.
- The README states conformance at contract 1.60 and the semantic-versioning policy, and says
  that a broker confirm is not evidence that AXIAM saw a message (§8).

- re-vendor at axiam 8df0e11 (the R1W1 tls_client_auth note, the spec digest)

- README at contract 1.60; the 1.0.0 changelog

- Contract 1.60 phase 1 - re-vendor CONTRACT.md, B4 and §15.6 tests, §8 note, changelog

- Contract 1.59 conformance statement and changelog (F-59-04)

- Generated documentation says what the types do (R-28, F-J11; R-29, F-J12)

- re-vendor CONTRACT.md at contract 1.59 (axiam fe369eb)

- Contract 1.58 conformance statement, usage, changelog

- scim_targets namespace required tests (CONTRACT §31)

- Saml namespace required tests (CONTRACT §29)

- re-vendor contract 1.58 artifacts and regenerate §27 surface

- Bump com.rabbitmq:amqp-client

- re-vendor openapi.json + management-registry.json after utoipa 6

- Bump the minor-patch group with 3 updates

- Updated CHANGELOG.md

### Fixed

- `SsfReceiver.poll` left earlier SETs recorded but unreturned when a later SET's key fetch or
  replay store failed. Every SET of a batch is now checked before any `jti` is recorded, so a
  failure that is no verdict raises having recorded nothing (§34.2 P1).
- A `5xx` on `cibaPoll` carrying an `error` member (AXIAM's own `500 {"error":"server_error"}`)
  ended `cibaAwait`; it is now retried under §16 and maps by status, whatever its body.
  `cibaAwait` also stops on a bodiless `4xx` and on a failure after the `200`: only a transport
  failure, `408`, `429` and `5xx` are transient.
- An unknown enum value carried back from a read into a write was sent as `""`; it is refused
  locally with a `ValidationError` naming the member.
- `updateClientRegistration` sent `[]` for a list the read lacked and dropped list items of an
  unexpected type.
- An initiate response without a positive `expires_in` is refused instead of read as `0`; a
  non-string `registration_access_token` or `client_secret` is dropped instead of kept in
  `extra()`.
- Generated documentation no longer calls bodies with optional members "every field
  required", no longer calls `ParseSamlSpMetadata` a sparse update body, and
  `scimTargets().create` documents the credential's binding to its URL.

- An unknown value is refused locally, never sent as ""; SSF event types are strings (R-22, F-J6)

- SamlServiceProviderInput refuses a null required member too (R-27, F-J10)

- A replacement body cannot be built without its required members (R-27, F-J10)

- Receiver telemetry, a missing expires_in, a mistyped registration secret (R-41, F-J9, F-J16, F-J14)

- The RFC 7592 replacement carries only what the read carried (R-23, F-J15)

- Poll never keeps a jti it does not return (R-1, F-J7; §32.8 helper test 8)

- CibaInitiateRequest.members() keeps the notification token Sensitive (R-19, F-J4)

- A 5xx on cibaPoll is transient whatever its body; decisive answers end cibaAwait (R-11, F-J2; R-12, F-J3)

- A tenant-path 401 never refreshes or re-sends the CIBA initiate (R-16, F-J5)

- Writes never ride OkHttp's connection-failure re-send (R-17, F-J1)

- Pin Maven 3.9.16 via the wrapper; Maven 3.10 breaks the Central bundle

### Security

- **No write is sent twice.** Management writes rode OkHttp's `retryOnConnectionFailure`,
  which re-sent a `PUT` after a pooled connection dropped once the server had read it; writes
  now go out on a client with it off (§34.2 P11). A `401` on the tenant-path
  `/t/{tenant_id}/oauth2/bc-authorize` refreshed the session and re-sent the CIBA initiate;
  both issuer forms are now recognised as OAuth2 endpoints, and the initiate follows no redirect
  and has no authenticator.
- **A JWKS outage is one fetch a minute, not one per SET** (§34.2 P6).
- `CibaInitiateRequest.members()` returns the `client_notification_token` as `Sensitive`
  rather than a plain string (§7 rule 2).

## [1.0.0-beta17] - 2026-09-25

### Added

- Add resource metadata, scoped role bindings, service accounts (§27.6.1)

- Add validateToken/introspectToken (§1.1.1/§10.3)

- Add authenticateDevice() (§6.1 rules 6-10)

- Wire acting-tenant scoping through AxiamClient

- Add acting-tenant scoping (§5.2 rule 1)

- Re-vendor contract 1.51 and regenerate the §27 surface

- **Re-vendored CONTRACT.md, openapi.json and management-registry.json from axiam
  `56fbe44`** (contract 1.51). `CONTRACT.md` byte-matches that commit (sha256
  `0ac7fd75f83c…`); `proto/` was already identical. The §27 surface is regenerated
  at 162 operations across 24 namespaces.

- **The acting tenant, `X-Axiam-Tenant` (CONTRACT.md §5.2 rule 1 / §5.2.2 rule 4).**
  `AxiamClient.Builder.withActingTenant(UUID)` at construction;
  `AxiamClient.actingTenant(UUID)` / `clearActingTenant()` on a built client, each
  returning a NEW handle over the same session rather than mutating the caller's —
  two handles acting on two tenants cannot race to overwrite each other's header.
  Carries through **every** `/api/v1` POST this client sends once set: `management()`,
  `checkAccess`/`batchCheck`, `refresh()`, `logout()`, and the self-service and
  WebAuthn POSTs (MFA enroll/confirm/setup enroll/confirm, resend-verification,
  password reset, WebAuthn register/authenticate/discoverable start and finish) —
  §5.2.2 rule 4 requires the header be sent "as normal" on the self-service calls
  too, never cleared or rewritten to route around it. The one exception is
  `webauthnSetupRegisterStart`/`Finish`, which §24.1 separately forbids from
  carrying any of this client's session state at all. Gated client-side, with zero
  wire calls, on `organizationLevel`/`reachableTenantIds` when this session holds a
  login result; sent as asked, letting the server's `403` answer, when it does not.
  REST-only — no gRPC metadata twin. Which calls count as "holding a login result"
  for this gate is enumerated precisely, and cross-checked against the server's own
  wire shapes, in the README's "Which sessions gate `actingTenant()`" table — a
  deliberate, verified divergence from axiam-rust-sdk for three of them
  (`loginOpaque`, `mfaSetupConfirm`, `webauthnSetupRegisterFinish`), which read real
  scope where the wire genuinely carries it rather than Rust's uniform "treat as
  unknown" for all four session-establishing paths outside `login`/`verifyMfa`. The
  §17 decision memo's key now includes the acting tenant, so a memoized answer for
  one tenant can no longer be returned for another within the TTL — verified by
  `theDecisionMemoDoesNotAnswerAcrossActingTenants`, which asks the same question
  through two handles acting on two different tenants and checks both answers are
  correct with two real wire calls, not one memoized one.

- **`AxiamClient.authenticateDevice()` / `authenticateDeviceAsync()`** — the §6.1
  mTLS device login (CONTRACT.md §6.1 rules 6–10), distinct from the existing RFC
  8628 `deviceLogin`. Reachable only on a client built with `clientCertificate(...)`
  (zero wire calls otherwise). Adopts the returned token as this client's
  credential; because the server sets no cookie on this route, every subsequent
  request has its `Cookie` header withheld entirely (`AuthInterceptor` swaps in a
  `LoadSuppressedCookieJar` for the call) so a stale `axiam_access` cookie from an
  earlier session cannot silently outrank the device token. Never
  enters the §9 refresh guard for this credential's own 401s — there is no refresh
  token for it.

- **`GrpcAuthzClient.validateToken`/`introspectToken` (+ `Async` twins)**
  (CONTRACT.md §1.1.1, §10.3) — the gRPC-only `TokenService` wrappers, sharing this
  client's existing channel and interceptor. The caller's own token authenticates
  the call; the inspected token travels only in the request message and is never
  defaulted from the caller's. `cnf` is modelled as optional and a present-but-empty
  confirmation stays distinct from an absent one.

- **Manifest: `resources[].metadata`** (CONTRACT.md §27.6.1 item 1) —
  `ManagementManifest.Builder.metadata(resourceKey, JsonNode)`. Sent on `Create`
  and, when stated, on `Update`; drift is JSON value equality of the whole object,
  never a key-by-key merge.

- **Manifest: the two-shape role binding** (CONTRACT.md §27.6.1 item 2) —
  `ManagementManifest.RoleBinding.role(key)` (plain, tenant-wide) and
  `.scoped(role, resource[, inherit])` (resource-scoped), on groups, users and
  service accounts. `inherit` reaches the wire only as `false`. A subject bound to
  one role twice — plain and scoped included — is refused before any request, as is
  a manifest-declared global role bound with `inherit: false`. A drifted binding is
  reconciled as unassign-then-assign, carrying the server's `tenant_scope` across;
  a failed assign re-assigns the previous binding, and `ApplyReport.StepOutcome`
  gains a `restored` field reporting whether that held.

- **Manifest: `service_accounts`** (CONTRACT.md §27.6.1 item 3) —
  `ManagementManifest.Builder.serviceAccount(key, name, description)` and
  `.assignServiceAccountRole(key, binding)`. Reconciled by name, which the server
  does not uniquely enforce: a stated name matching more than one existing account
  fails `plan` before any write. `description` is the only field `Update`
  reconciles. A `Create`'s one-time `client_secret` is on
  `ApplyReport.createdServiceAccounts()`, survives a later action of the same
  `apply` failing, and `apply` never calls `rotate_secret` to reconcile anything.

- `ApplyReport.StepOutcome` gains `createdServiceAccount` and `restored` components
  (a new canonical constructor; the pre-1.51 two-argument constructor still
  compiles unchanged) and `ApplyReport.createdServiceAccounts()`.

- `scripts/gen_management.py`: an externally-tagged-`oneOf` emitter (a sealed
  interface plus a hand-written `JsonSerializer`/`JsonDeserializer` pair) and a
  `DEFAULT_TRUE_WHEN_ABSENT` name list with an `inherits()` accessor, fixing the two
  generator defects the contract 1.51 re-vendor exposed (see Fixed).

### Changed

- Re-vendor CONTRACT.md at contract 1.52

- C-12 corrections to README and CHANGELOG

- A plain binding over a scoped assignment plans as Update

- Contract 1.51 in README and CHANGELOG

- Bump the minor-patch group with 3 updates

- **CONTRACT.md re-vendored at contract 1.52.** Copied byte for byte from axiam `80bc7aa`
  (sha256 `c7954eec…`), the merge of the C-12 cross-SDK conformance review
  (ilpanich/axiam#500). 1.52 changes no wire behaviour: it writes rules N1–N6, which
  this SDK's C-12 fixes (#103) already implement. The README's conformance line
  moves to 1.52.

- `AxiamClient` gained an internal rebind constructor and an `isPrimaryHandle` flag:
  `close()` on a handle returned by `actingTenant`/`clearActingTenant` now flips
  only that handle's own closed flag and leaves the shared `OkHttpClient`
  (connection pool, dispatcher) running for every other handle over the same
  session — previously undefined/unsafe, since every handle shared one transport.

### Fixed

- Accept a stated inherit:true; still never send it

- A refused device login, and refresh(), change no state

- Never refresh a device credential; never send a stale token

- Withhold a prior session's bearer/CSRF from the device POST

- Send X-Axiam-Tenant on every eligible /api/v1 call (§5.2.2 rule 4)

- VerifyAccessToken() now refuses a cnf-bound token (§10.1 rule 9)

- Update Contract135Test for the regenerated request arity

- Exclude the device login path from refresh-guard retry

- **`scripts/gen_management.py`: `SubjectAltName` is an externally tagged `oneOf`**
  (`{"dns": …}` / `{"ip": …}`). The generator recognised neither that shape nor any
  `oneOf` without a common discriminator field, and emitted an empty record that
  serialized as `{}` — which the server refuses. It is now a sealed interface
  (`SubjectAltName` / `SubjectAltNameDns` / `SubjectAltNameIp`) with a hand-written
  serializer/deserializer pair.

- **`scripts/gen_management.py`: a required `inherit` on the three role-side
  listings** (`RoleUserAssignment`/`RoleGroupAssignment`/`RoleServiceAccountAssignment`)
  is now decoded as optional and defaults to `true` when the server omits it (a
  server older than contract 1.51 always does), via an `inherits()` accessor —
  CONTRACT.md §27.13 S-10 rule 3. Previously the field was still decodable (Jackson
  does not enforce "required" by default, unlike languages whose codegen would fail
  the whole response), but nothing gave a caller the correct default, and a boxed
  `Boolean` read as absent was one accessor call away from being misread as `false`.

- `CertificateType` already decoded an unrecognised value (including the new
  `"Server"`) openly rather than failing the response — CONTRACT.md §27.13 S-7 rule
  2 needed a test, not a code change; see `Contract151ModelsTest`.

- **C-12: the device POST no longer carries a prior session's bearer token**
  (CONTRACT 1.52 N4.1). `AuthInterceptor` excluded `/api/v1/auth/device` from the
  cookie jar but not from the `Authorization`-attaching branch or the proactive
  near-expiry refresh, so a client that already held a cookie/bearer session sent
  that session's access token — and could trigger an unwanted refresh of it —
  on the very call meant to authenticate as the device instead.

- **C-12: `GrpcAuthzClient` never refreshes an adopted device credential's
  `UNAUTHENTICATED`** (CONTRACT 1.52 N4.5). `callWithRefreshRetry`/
  `callAsyncWithRefreshRetry` entered the shared refresh guard on any
  `UNAUTHENTICATED`, with no check for an adopted §6.1 device token — there is no
  refresh token for one. It now surfaces as `AuthError` verbatim, with no refresh
  attempt, exactly like the REST 401 on the same credential.

- **C-12: `GrpcAuthzClient` could send a stale pre-adoption token after a device
  login** (CONTRACT 1.52 N4.3). `currentAccessToken` preferred the shared
  `RefreshGuard`'s cache unconditionally; a refresh that happened before
  `authenticateDevice()` left an entry there that outranked the newly adopted
  device token on every gRPC call afterward. The adopted device token now takes
  priority unconditionally.

- **C-12: a refused `authenticateDevice()` call changed client state anyway**
  (CONTRACT 1.52 N4.2). `onCredentialChange()` ran *before* the device POST,
  so a `401` still dropped the previous credential, the §17 decision memo and
  the §5.2 acting-tenant gate. It now runs only after the server confirms
  success.

- **C-12: `refresh()` dropped an adopted device credential** (CONTRACT 1.52
  N4.4). `refresh()` called the full `onCredentialChange()`, which clears an
  adopted §6.1 device token — so calling `refresh()` while one was held silently
  fell back to whatever stale cookie-session token remained in the jar, or threw
  "no access token to refresh" after already discarding the device credential.
  `refresh()` now uses a narrower reset that leaves the credential untouched.

### Breaking

- **C-12: `ManagementManifest` now accepts a stated `inherit: true` on a
  resource-scoped role binding** (CONTRACT 1.52 N6.2). `ManifestValidation`
  used to refuse it client-side, before any request — a value the contract
  requires this SDK to accept, planned exactly like an omitted `inherit` and
  never sent on the wire as a literal `true`. A manifest built with
  `RoleBinding.scoped(role, resource, true)`, which used to throw
  `NetworkError` from `build()`, now builds and applies successfully.

- **`JwksVerifier.verifyAccessToken` now enforces CONTRACT.md §10.1 rule 9 — a real
  defect, fixed.** This is the entry point `AxiamAuthenticationFilter` (the SDK's
  default servlet-container guard, reachable via `AxiamAutoConfiguration`) calls for
  every request, and it used to return a token's claims without ever checking
  `cnf`. A certificate-bound token — exactly what the new `authenticateDevice()`
  mints by default — was therefore accepted as an ordinary bearer token by every
  route this SDK guards; a device token lifted off a device, or replayed on any
  other connection, opened anything `AxiamAuthenticationFilter` protected.
  `verifyAccessToken` now refuses any token carrying `cnf` unconditionally, since it
  has no transport evidence to offer. A resource server that intends to accept
  device tokens must call `verifySenderConstrained(token, tenantId,
  presentedThumbprint)` instead, with the thumbprint read from the connection
  (`AxiamAuthenticationFilter` now does exactly this, from the standard
  `jakarta.servlet.request.X509Certificate` request attribute a servlet container
  populates for a TLS client-auth handshake — never a header) — a resource server
  that upgrades and does not configure client-certificate authentication on its
  connector will see `401` for a device token it previously accepted.

- **A resource-scoped role binding drift now reconciles as `Update`.** Before 1.51
  the manifest compared only presence of a binding; a plain manifest binding over a
  server assignment that was actually scoped to a resource read as `NoChange`. It is
  now correctly an `Update` (rebind), matching CONTRACT.md §27.6.1's definition of
  the plain shape as "no resource".

### Declines

- `webhooks` in the manifest (§27.6) — matches the Rust reference's own decline; no
  consumer has asked for it and the contract names it without specifying a shape.

## [1.0.0-beta16] - 2026-09-19

### Added

- MCP resource-server helpers (CONTRACT.md §28, contract 1.48)

- **MCP resource-server helpers (`io.axiam.sdk.mcp`, CONTRACT.md §28, contract
  1.48) — opt-in and off by default.** The resource-server half of the Model
  Context Protocol authorization handshake: `Mcp.protectedResourceMetadata`
  builds and validates the RFC 9728 protected-resource metadata document an
  MCP server publishes about itself, and `Mcp.bearerChallenge` builds the
  `WWW-Authenticate` value that starts a client's discovery. Neither performs
  network I/O, so §16's retry policy and §9's single-flight refresh do not
  apply, and neither is ever consulted when deciding whether a request is
  authorized — that stays §10.1's and §11's decision, unchanged.

  Three Spring MVC collaborators build on it: `AxiamAuthenticationFilter`
  gains a `resourceMetadataUrl` constructor argument (reusing its
  `JwksVerifier`'s already-configured expected audience — §28 adds no second
  audience option, and refuses at construction if the two are set
  inconsistently) and now answers its own credential-rejected 401 with the
  challenge; `AxiamMcpAuthenticationEntryPoint` answers the *other* 401 (no
  credential at all), which the filter itself cannot own in Spring's filter
  model since the request may yet reach a route that permits anonymous
  access; `AxiamAuthorizationInterceptor` gains the same `resourceMetadataUrl`
  option and answers its own 401 plus a `@AxiamRequireAccess` denial whose
  `reason_code` is `no_grant` with the scope-specific `insufficient_scope`
  hint, deferring to a successfully-minted `UmaChallenger` ticket when both
  apply; `AxiamProtectedResourceMetadataController` is the `@RestController`
  serving the document itself, at its own derived (never chosen) path,
  unauthenticated, with `Cache-Control: public, max-age=3600` and
  `Access-Control-Allow-Origin: *` — `AxiamAuthenticationFilter` exempts that
  exact path from its otherwise-global authentication check.

  With `resourceMetadataUrl` unset, every guard's behaviour is byte-for-byte
  what it was before §28 existed — asserted by a regression test that checks
  the header's absence explicitly rather than the response status.

  `io.axiam.sdk.grpc` is untouched: it is entirely the *client* role (calling
  AXIAM's own `TokenService`/`AuthzService`), never a resource-server-side
  guard for inbound gRPC calls, so §28.5 rule 8's optional gRPC
  `www-authenticate` trailer has no guard to attach to here. `io.axiam.sdk.amqp`
  is untouched because §28.5 rule 8 forbids an AMQP equivalent outright.

  `CONTRACT.md`, `openapi.json` and `proto/` re-vendored from the `axiam`
  repository's `claude_dev/mcp-authorization-server-plan.md` branch (contract
  1.48) — ahead of `axiam` `main` until that phase lands; `proto/` is
  byte-identical to the previous vendored copy. **Superseded in part by
  F-28-01 below**: re-syncing from a phase branch is what contract 1.49 now
  forbids, and both artefacts are re-synced once, from `main`, after Phase 21
  lands.

### Changed

- Re-sync CONTRACT.md 1.50 and management-registry.json from axiam main @ da94e1d04

- F-28-01 — re-sync CONTRACT.md 1.49, openapi.json and management-registry.json from axiam main @ e4c62180e

- Restore the rule 8 pin's lost edge; name §28 in the conformance statement

- Regenerate management surface from re-vendored openapi.json

- **`Rule8CallerCredentialTest`'s dependency-surface pin is tightened again**
  (CONTRACT.md §10.1 rule 8 / SEC-085, §28.11 row R-12, T21.9 T9d). §28's
  `resourceMetadataUrl` overload had widened the pin from "exactly one public
  constructor with these two parameters" to "every public constructor takes
  only a `JwksVerifier` and `String`s". That still refuses every
  **object**-shaped credential — which is what SEC-085 was, and what the
  existing field type-scan enumerates — but it would admit a **String**-shaped
  one: a parameter carrying a client secret or a bearer token satisfies "a
  verifier and Strings", and a `String` field holding it passes the type scan
  too. The cross-SDK review judged that a real, narrow weakening of a
  security-invariant test. The repair **adds** an assertion and relaxes none:
  the filter's declared instance fields are now pinned to a name allow-list, so
  any new field of any type fails the test until someone adds it deliberately.
  A credential has to be stored somewhere to be reachable, and a name
  allow-list catches it whatever its type. No production code changes.

- **Contract conformance statement corrected** (CONTRACT.md Closing Notes,
  §28.11 row R-3, T21.9 T9d). The README claimed *contract 1.38* and did not
  name §28, while the vendored `CONTRACT.md` was already at 1.48 and this
  SDK's §28 support shipped with it. The statement follows the code, which is
  the contract's own rule; it now reads *contract 1.48* and names §28.

- **F-28-01 — `CONTRACT.md`, `openapi.json` and `management-registry.json`
  re-synced from `ilpanich/axiam` `main` @ `e4c62180e`, with the §27
  management surface regenerated in the same commit.** This resolves the
  F-28-01 follow-up previously recorded under *Deferred*: the copies re-synced
  above came from a **phase branch** (CONTRACT.md §28.11 row R-1), and contract
  1.49 requires a vendored artefact to be re-synced from a **merged** `main`,
  never a phase branch. The three artefacts are now byte-identical to that
  commit:

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract **1.49**) | `2493348c32852fd1972696d3c1672021cb8f878c` |
  | `openapi.json` | `b75e30eaa3597d2e1063bb50e7c0e469634ba60b` |
  | `management-registry.json` | `4619f441aac0b1f4ed18da7ad45178ca14a3f449` |

  `proto/` was already byte-identical to `main` and is untouched. Contract 1.49
  is clarifying only, so no hand-written SDK behaviour changes with it; the
  README's conformance statement now names *contract 1.49* (and the §27
  operation count it quotes, which had lagged at 158).

  `scripts/gen_management.py` regenerated the §27 surface from the new
  registry; the operation count moves **160 → 162** across the same 24
  namespaces:

  - `ManagementApi.oauth2Clients()` gains `createRegistrationToken`
    (`POST /api/v1/oauth2-clients/registration-tokens`, 201 →
    `CreateRegistrationTokenResponse`) and `listRegistrationTokens`
    (`GET` on the same path → `List<RegistrationTokenResponse>`) — the T21.4
    initial-access-token routes for RFC 7591 dynamic client registration,
    already present in the previously vendored `openapi.json` but absent from
    the previously vendored registry.
  - New model `CimdPolicy` (T21.5 client ID metadata documents), and a nullable
    `cimd` component on `OidcPolicy`, `SetOrgSettings` and
    `TenantSettingsOverride` (with its builder setter). As with every earlier
    schema delta on this generated surface, those records' canonical
    constructors gain one component.
  - The `dcrMaxClients` / `dcrUnusedClientTtlDays` component docs carry the
    T21.8 wording (each counted and swept once per mechanism, `dcr` and
    `cimd`).
  - `ManagementSurfaceGeneratedTest` and `ManagementSparseBodiesGeneratedTest`
    regenerated with the surface, never hand-edited.

### Breaking

- **`CreateRegistrationTokenResponse.initialAccessToken` is now
  `io.axiam.sdk.Sensitive`, not `String` (CONTRACT.md §27.5, contract 1.50,
  security fix).** The RFC 7591 §1.2 initial access token returned by
  `ManagementApi.oauth2Clients().createRegistrationToken(...)` is a plaintext
  one-time credential — shown once, never retrievable — but contract 1.49's
  `management-registry.json` published `sensitive_response_fields: []` for that
  operation, so the generated record carried it as a bare `String` and it
  appeared verbatim in the record's `toString()` rendering. That is exactly the
  leak §7 rule 1 and §27.5 exist to prevent. Contract 1.50 adds the
  `(CreateRegistrationTokenResponse, initial_access_token)` pair to the
  registry's curated table, which now names **fifteen** operations rather than
  fourteen.

  | | Before (1.49) | After (1.50) |
  |---|---|---|
  | Component type | `String initialAccessToken` | `Sensitive initialAccessToken` |
  | `toString()` | prints the token | prints `[SENSITIVE]` |

  **Migration.** Reading the value now takes the explicit §7 rule 3 reveal:

  ```java
  // before
  String token = response.initialAccessToken();
  // after
  String token = response.initialAccessToken().expose();
  ```

  No plain-string accessor is kept alongside it: contract 1.50 forbids one,
  since the plain accessor is precisely the leak. The wire shape is unchanged —
  `openapi.json` and `proto/` do not move — so only source compatibility breaks,
  and only for a caller that reads this one field.

  Vendored from `ilpanich/axiam` `main` @ `da94e1d04` (merge of #480, the
  contract-1.50 change; the 1.49 merged-`main`-only rule holds):

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract **1.50**) | `28c163e32d253edca01f3040540e01212c5460f2` |
  | `management-registry.json` | `aab87fd799101457ebd92223643cb2ad10a6bbe7` |
  | `openapi.json` (unchanged) | `b75e30eaa3597d2e1063bb50e7c0e469634ba60b` |

  `proto/` was already byte-identical to that commit and is untouched.
  `scripts/gen_management.py` regenerated the §27 surface in the same commit;
  the operation count stays **162** across the same 24 namespaces, and the only
  generated movement is this field's type plus the §27.5 rule 3 "returned once"
  note now emitted on `Oauth2ClientsApi.createRegistrationToken`'s javadoc. The
  README's conformance statement now names *contract 1.50*.

## [1.0.0-beta15] - 2026-09-15

### Added

- Sign_csr management op and a session-less passkey setup pair (#93)

- Add `certificates.sign_csr` — an end-entity certificate from a caller CSR

- Add `webauthnSetupRegisterStart`/`Finish` — a passkey as the first factor at forced enrolment

- **`certificates.sign_csr` — an end-entity certificate from a caller-supplied
  CSR (management API, contract 1.45).** `POST /api/v1/certificates/sign-csr`,
  generated onto `ManagementApi.certificates()` from the re-vendored
  `management-registry.json`/`openapi.json`; the operation count moves 159 →
  160 and the surface test's expected set was regenerated with it, never
  hand-edited.

  The response is the existing `Certificate` model, not `GeneratedCertificate`:
  a CSR-signed certificate has no private key for AXIAM to return, and
  `GeneratedCertificate`'s mandatory `private_key_pem` would have to be `null`
  on every response this operation produces — a field that lies about every
  value it ever holds. §27.5 records `sign_csr` as deliberately absent from
  the `Sensitive<T>` table for the same reason. A reflective model test
  (`signCsrReturnsCertificateWithNoPrivateKeyField`) asserts the return type
  carries no `private`-named field and nothing wrapped in `Sensitive<T>`, so a
  future generator or registry change that reattached a key field would fail
  here rather than ship silently.

- **`webauthnSetupRegisterStart` / `webauthnSetupRegisterFinish` — a passkey
  or security key as the first factor at forced enrolment (CONTRACT.md §24.1,
  §25.2 rule 2, contract 1.45).** The WebAuthn twins of `mfaSetupEnroll` /
  `mfaSetupConfirm`: `POST /api/v1/auth/webauthn/setup/register/start` and
  `.../finish`, each with a `*Async` `CompletableFuture` twin per §1. There is
  no session at forced first-login enrolment — the setup token from the
  `mfaSetupRequired` outcome is the only credential, and it travels in the
  request body.

  Unlike `webauthnRegisterStart`/`Finish`, this pair takes **no** session and
  MUST NOT attach one: an already-signed-in client's `Authorization` header,
  CSRF token and cookie are all withheld from these two requests even when a
  session is configured. `AuthInterceptor` gained a same-shaped exclusion to
  the one it already carries for the refresh endpoint, plus — OkHttp 5.x
  having dropped `BridgeInterceptor`'s "only load a cookie when the request
  carries none" guard, which no longer left an explicit header alone — a
  per-call `Chain#withCookieJar` override whose `loadForRequest` is always
  empty but whose `saveFromResponse` still delegates to the real jar, so a
  successful `finish`'s `Set-Cookie` response is still captured and the client
  ends up authenticated exactly as after `login()`.

  `webauthnSetupRegisterFinish` adopts credentials exactly as `mfaSetupConfirm`
  does (§25.2 rule 2): the two ways of completing a forced enrolment leave the
  client in the same state. Both `setup_token` and `state_token` are
  `Sensitive<T>` and never decoded — opaque, per §24.1. Nine new tests in
  `AxiamClientWebauthnTest` cover the no-session-credential guarantee (asserted
  on the transport, with a session configured), the same guarantee across a
  reactive 401 retry (`AuthAuthenticator` gained the same path exclusion
  `AuthInterceptor` did — a 401 here must not "fix itself" by attaching the
  session's credential), the adoption assertion, the `503` not retried on
  `start`, the `403` policy message surfacing verbatim on `finish`, and token
  opacity.

- Re-vendored `CONTRACT.md` (1.45), `openapi.json`, `management-registry.json`
  and `proto/` from `axiam` (`3d5b279`). `proto/` was already current — no
  changes.

### Changed

- Re-vendor CONTRACT.md at 1.46

- Bump the minor-patch group with 2 updates

- Bump dev.sigstore:sigstore-maven-plugin

- Bump actions/setup-java from 6.0.0 to 6.0.1

## [1.0.0-beta14] - 2026-09-13

### Added

- §10.4 revocation feed, §21.3.1 alias refusal, §16 T-262 tests

- **CONTRACT.md §10.4 — an optional session-revocation feed poller (contract
  1.44).** `io.axiam.sdk.internal.RevocationFeed`, passed to a new
  three-argument `JwksVerifier(baseUrl, policy, revocationFeed)` constructor.

  Local verification proves a token was issued and has not expired, never that
  the session behind it still exists — so a logout or a role removal does not
  reach a token already in a caller's hands until it expires, up to fifteen
  minutes. A deployment that publishes `GET /oauth2/revocations` lets a guard
  close that to **one poll interval**, for one cacheable fetch per interval
  rather than the round trip per request gRPC introspection costs.

  Nothing changes unless you pass one: the one- and two-argument constructors
  are untouched and remain the default. It never fetches on the request path
  after the first call — `verifyAccessToken` reads a cached set. And it never
  fails closed: an unreachable feed, a non-`200`, an unparseable body or an
  unknown `alg` all behave exactly as no feed at all, and specifically not as
  an empty list, which would assert that nothing has been revoked. A token with
  no `sid` is never matched against it, and there is no fallback to `jti`.
  `RevocationFeed` is thread-safe, so one instance can serve several guards.

- Two tests pinning CONTRACT.md §16 against the server's new answer for a
  contended write — `503` with `Retry-After: 1` (AXIAM T-262). No behaviour
  changed: §16.3 already retried `5xx` on an eligible operation and `Retry` —
  the implementation whose parameters the contract adopted — already honoured
  `Retry-After` as a floor. Both halves are asserted through the public surface
  with a wire count, because a retry policy nobody exercises that way is the
  failure §16.7 exists for.

### Changed

- Re-vendor the final CONTRACT.md (1.44) from the axiam branch

- **A malformed `mtls_endpoint_aliases` entry now throws instead of falling
  back to the top-level endpoint** (CONTRACT.md §21.3.1 vector C, contract
  1.43).

  Falling back looks like the safe answer and is the dangerous one: the caller
  asked to authenticate with a certificate, the operator published something
  unusable, and sending the certificate to the front-channel host authenticates
  nothing while appearing to work.

  "Malformed" means not an absolute URL, or a scheme weaker than the top-level
  endpoint the alias replaces — comparing like with like, so an `http` alias
  for an `http` endpoint (a development deployment) is still accepted.

  The refusal is an `AuthError`, not a `NetworkError`: nothing failed in
  transport, and §16.3 retries `NetworkError` and only `NetworkError`, so the
  other choice would have retried a permanent misconfiguration three times and
  reported it as a transient one. It is per endpoint, so one malformed alias
  leaves every other endpoint working, and a client built without
  `clientCertificate(...)` never reads the member at all.

- Re-vendored `CONTRACT.md` (1.44), `openapi.json`, `management-registry.json`
  and `proto/` from `axiam`, and regenerated the §27 management surface. The
  surface gains `SessionResponse`, whose T-254 replay fields were published
  server-side at 1.0.0-beta13.

## [1.0.0-beta13] - 2026-09-12

### Added

- Push RFC 9449 §10.1 dpop_jkt on oidcPar

- Model the two contract-1.42 discovery members as optional

- Prefer RFC 8705 §5 mtls_endpoint_aliases on mTLS calls

- **RFC 9449 §10.1 `dpop_jkt` on `oidcPar` (SDK contract 1.42).** A six-argument
  `oidcPar`/`oidcParAsync` overload pushes the JWK thumbprint of the DPoP key
  the client will present at the token endpoint, binding the authorization code
  to that key when the request is *created* rather than only at redemption —
  without it, a code intercepted in the front channel is redeemable by whoever
  holds *a* DPoP key (RFC 9449 §10).

  The thumbprint is caller-supplied: this SDK implements the resource-server
  half of DPoP (`DpopVerifier`, CONTRACT.md §21.7.2) and ships no client-side
  proof generator, so it holds no key to derive one from and will not invent
  it. The field is sent verbatim and **only** when non-null and non-empty —
  absent and empty are different requests to the server. The five-argument
  overloads are unchanged and push no `dpop_jkt`.

  `request_uri`, which contract 1.42 also added to the
  `PushedAuthorizationRequest` wire schema, is deliberately **not** exposed. RFC
  9126 §2.1 makes it the one authorization parameter a client MUST NOT push: a
  pushed `request_uri` chains one PAR record to another, and upstream models the
  field so the server can *refuse* it.

- **`code_challenge_methods_supported` and
  `token_endpoint_auth_signing_alg_values_supported` on `OidcConfiguration`
  (SDK contract 1.42, RFC 8414).** Both are modelled `@Nullable` with an absent
  default even though `openapi.json` marks them required, per CONTRACT.md
  §21.5: *RFC 8414 defines no default for this member, so its absence does not
  mean `S256`*. The discovery model must keep parsing a document from a
  non-AXIAM OP (§12.3 rule 6), and `null` carries information — "the OP
  published nothing" — that an empty list would destroy. Both are
  informational; the SDK's PKCE method stays pinned to `S256`.

  `OidcConfiguration` keeps a constructor at its pre-1.42 arity, defaulting both
  new components to `null`, so existing `new OidcConfiguration(...)` call sites
  still compile.

- **RFC 8705 §5 `mtls_endpoint_aliases` (SDK contract 1.40, CONTRACT.md §21.3
  rule 2).** `OidcConfiguration` gains an optional `mtls_endpoint_aliases`
  component (the new `io.axiam.sdk.oidc.MtlsEndpointAliases` record), and the
  §12 helpers now prefer an alias over the top-level entry of the same name on
  any call made over mutual TLS — that is, from a client built with
  `clientCertificate(...)`. Six operations reach the token endpoint
  (`oidcExchange`, `oidcRefresh`, `loginClientCredentials`, `devicePoll`,
  `tokenExchange`, `umaExchangeTicket`), plus `introspect`, `revoke`,
  `deviceAuthorize` and `oidcPar`.

  A null component means "this deployment terminates mutual TLS on the issuer's
  own host", never "mTLS is unsupported": a client without it keeps using the
  conventional endpoints instead of failing. Every component of
  `MtlsEndpointAliases` is `@Nullable`, so an endpoint a partial object does
  not name falls back rather than failing the whole document. No alias is
  synthesised for `authorization_endpoint`, `end_session_endpoint` or
  `jwks_uri`, which are front-channel or public. `issuer()` does not move, and
  §12.4 rule 3 still compares a token's `iss` against it by exact string —
  including for a token minted at an alias endpoint.

  `OidcConfiguration` keeps a constructor at its pre-1.40 arity, defaulting the
  new component to `null`, so existing `new OidcConfiguration(...)` call sites
  still compile.

### Changed

- Record the 1.40 → 1.42 re-sync in CHANGELOG and README

- Re-vendor CONTRACT/openapi/registry at 1.42 and regenerate §27

- Bump the minor-patch group with 4 updates

- Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` from
  `ilpanich/axiam` at SDK contract **1.42** — two revisions, 1.40 → 1.42, since
  the previously vendored copy was 1.40. The registry grew from 155 to **158
  operations across 24 namespaces**: `privacy.list_consents`,
  `privacy.grant_scope_consent` and `privacy.withdraw_scope_consent`. The §27
  surface was regenerated (`scripts/gen_management.py`), adding `PrivacyApi`
  methods and the `AuthnRequestParamsMode`, `ConsentView`, `GrantScopeConsent`
  and `OidcPolicy` models, and extending `ClientAuthMethod` (+
  `client_secret_basic`), `CreateOAuth2ClientRequest`,
  `UpdateOAuth2ClientRequest`, `OAuth2ClientResponse`, `SecuritySettings`,
  `SetOrgSettings` and `TenantSettingsOverride`.

  `proto/` is byte-identical upstream, so no gRPC stub was regenerated.

  Additive throughout: no public API was removed or renamed, and the two new
  `OidcConfiguration` components plus the `dpop_jkt` overload are the only
  hand-written surface changes.

### Fixed

- Replace, never append, tenant_id on a discovery-advertised endpoint

- **A tenant-scoped discovery document no longer produces a doubled
  `tenant_id` (SDK contract 1.42).** Since 1.42 the server publishes
  `?tenant_id=<uuid>` inside the token, revocation, introspection,
  device-authorization, PAR and end-session endpoints it advertises, whenever
  the discovery request named a tenant or the deployment sets
  `oauth2_default_tenant_id`. Every `/oauth2/*` URL in this SDK is built by one
  helper, which used OkHttp's `HttpUrl.Builder.addQueryParameter` — and that
  *appends*. Against such a document it emitted
  `?tenant_id=A&tenant_id=B`: two values for the parameter that decides which
  tenant's users a token is minted for, resolved by whichever one the server's
  query parser reached first.

  The helper now removes any `tenant_id` the endpoint carried before adding the
  resolved one, and preserves every *other* query parameter — RFC 6749 §3.1/§3.2
  require a client to retain the endpoint's own query component. The resolved
  value wins on disagreement: it is the tenant the caller (or the live session)
  authenticated against, and a deterministic answer beats one that depends on
  parser ordering. `logoutUrl` is unchanged — it adds no `tenant_id` of its own
  and carries the document's through verbatim.

  Affected any deployment that sets `oauth2_default_tenant_id` or serves
  tenant-scoped discovery; unaffected deployments saw identical URLs before and
  after.

## [1.0.0-beta12] - 2026-09-06

### Changed

- Make the §27 drift-check gate the release

## [1.0.0-beta11] - 2026-09-04

### Fixed

- Regenerate the §27 surface for the WebAuthn policy fields

- Regenerated the §27 management surface from the vendored
  `management-registry.json` / `openapi.json`. The v1.0.0-beta09 re-vendor
  carried the WebAuthn user-verification policy — `SecuritySettings.webauthn`,
  and `webauthn_user_verification` on the organization and tenant settings
  requests — without regenerating the code emitted from it. This SDK's
  drift-check runs on pull requests only, so beta09 and beta10 both published a
  surface in which the new policy could be neither read nor set.
  `python3 scripts/gen_management.py --check` is green again.

## [1.0.0-beta10] - 2026-09-03

### Changed

- Maintenance release — no notable changes since v1.0.0-beta09.

## [1.0.0-beta09] - 2026-09-02

### Changed

- Maintenance release — no notable changes since v1.0.0-beta08.

## [1.0.0-beta08] - 2026-09-02

### Added

- The four public "Sign in with X" operations (CONTRACT §12.1, 1.38)

- **Contract 1.38: the four public "Sign in with X" operations.** `ssoProviders`,
  `ssoStartOauth2`, `ssoCompleteOauth2` and `ssoCompleteHandoff`, under the exact
  CONTRACT.md §12.2 Java names, on the same `AxiamClient` as the nine §12
  operations that came before, and added to the `OidcOperations` interface that
  names the vocabulary. Each has a `*Async` `CompletableFuture` companion, the
  per-language exception §12.2's Java note allows. New records
  `FederationProvider` and `FederationProviderList`, matching the §12.1 SDK-type
  table, carrying the `PROTOCOL_*` discriminants and the
  `HANDOFF_QUERY_PARAM`/`HANDOFF_CODE_TTL_SECONDS` constants. Upstream:
  ilpanich/axiam#398.

  Four rules an implementation can satisfy by accident and break by accident, so
  each is stated in the code and carries a test:

  - **An empty provider list is a success** (§12.1 note 9). An unknown
    organization, a known one with nothing configured, and a request naming no
    workspace at all all answer `200 []`. `ssoProviders` returns each as an
    ordinary result and never synthesises a not-found: the endpoint is shaped so
    it cannot enumerate organization or tenant slugs, and distinguishing the
    three client-side would rebuild that oracle. It is therefore also the one
    federation operation that does *not* throw client-side when no workspace
    resolves — a client-side refusal would be that same two-valued answer by
    another route.
  - **`protocol` selects the start operation** (§12.1 note 10), never
    `providerKind`. It is the wire string rather than an enum, so a value added
    server-side cannot become a deserialization failure for the whole list.
  - **PKCE on the OAuth2 variant is server-side** (§12.1 note 11). Nothing here
    computes a verifier or sends a challenge, and a test asserts the absence
    rather than leaving it to be noticed.
  - **A `400` from a start call is a configuration refusal** (§12.1 rule 12a,
    new at 1.38): the deployment rejecting a `redirectUri` whose origin is
    neither its own issuer nor listed in `AXIAM__AUTH__SSO_SPA_ORIGINS`. It
    surfaces as `NetworkError` — §2's `400` row, the taxonomy's
    configuration/programming-error member, distinct from the `AuthError` a
    `401` gets — and is not retried.

  A handoff `401` is terminal: `ssoCompleteHandoff` makes exactly one wire call,
  so it cannot become a retry by accident.

- `AxiamClientLoginProvidersTest` — 20 tests. The wire-shape half reads the
  vendored `openapi.json` and asserts method, path, media type, the success
  schema names, that the `ssoProviders` identifiers are declared `in: query`, and
  that neither OAuth2 start schema carries PKCE material; the SDK half asserts
  what actually reaches the wire matches. The rule half covers note 9 (all three
  empty-list cases, plus that a workspace-less request is still *sent* while
  `ssoStart` refuses the same client), note 10 (all three dispatch branches, with
  a `Saml` fixture whose `provider_kind` is `google` so a kind-based dispatch
  fails), note 12 (terminal `401`, exactly one request) and rule 12a (a `400`
  from either start operation is `NetworkError` and unretried; a `401` from the
  same endpoint stays `AuthError`). The four `*Async` companions are asserted to
  exist and delegate.

### Changed

- State contract 1.38 conformance and document the thirteen §12 operations

- Regenerate the §27 surface from the re-vendored artifacts

- Wire shape and the four load-bearing rules for the 1.38 operations

- Re-vendor CONTRACT.md 1.38, openapi.json and management-registry.json

- Bump actions/setup-java from 5.7.0 to 6.0.0

- Bump com.rabbitmq:amqp-client in the minor-patch group

- Re-vendored `CONTRACT.md` (1.29 → 1.38), `openapi.json` and
  `management-registry.json` byte-for-byte from `ilpanich/axiam@1c457f6`.
  `proto/axiam/v1/` and `opaque-test-vectors.json` did not change upstream and
  were re-verified as already identical rather than re-copied.
  `management-registry.json` moves only its `spec_digest`: `operation_count`
  stays at 155, so no §27 operation was added or removed.

- Regenerated the §27 management surface (`python3 scripts/gen_management.py`),
  as §27.8 requires whenever the vendored artifacts move. `openapi.json` gains
  ten fields on the federation-config schemas (`allow_tenant_inheritance`,
  `allowed_issuer_tenants`, the two Apple identifiers, the OAuth2 endpoint trio,
  `provider_kind`/`provider_slug`, `button_icon`, `scopes`/`effective_scopes`,
  `has_bundled_mark`, `mints_client_secret`, `pkce_required`), so the three
  federation-config models and the two generated tests move with it. The
  operation surface itself is unchanged.

- The README's contract-conformance statement names **contract 1.38** and §12's
  thirteen operations, and its §12 section documents the four new ones, the
  protocol-dispatch table, the faithful `FederationProvider` shape, and the
  rule-12a taxonomy mapping.

## [1.0.0-beta07] - 2026-08-30

### Changed

- Re-vendor AXIAM contract 1.36

- **Documented contract 1.36, which this SDK already vendors.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` were re-vendored from the
  `sdks/` sources in [`ilpanich/axiam`](https://github.com/ilpanich/axiam)
  (ilpanich/axiam#396) as part of the 1.0.0-beta06 release, whose note recorded
  only "no notable changes". That understated it — the contract moved in that
  release — and v1.0.0-beta06 is tagged, so the correction is recorded here
  rather than by editing a released section. No SDK code changed with the
  artifacts; the three entries below are why not.

- **§5.2.2 rule 4 is new, and is an errata rather than a wire change.** The
  server now scopes every *self-service* endpoint to `principal_tenant_id`
  rather than to the acting tenant — `GET`/`PUT /users/{own id}`, that user's
  `mfa-methods`, `POST /users/{own id}/reset-mfa`, `POST /auth/mfa/enroll` and
  `/confirm`, `POST /auth/webauthn/register/start` and `/finish`, `POST
  /users/me/resend-verification`, the §25 account export and erasure for the
  caller's own id, and `GET /oauth2/userinfo`. Each of those answered `404` for
  an organization-level caller that had switched to another tenant and now
  succeeds. No request or response field is added, so nothing here is a wire
  change.

  The rule also forbids the obvious workaround: an SDK MUST NOT clear or rewrite
  the acting-tenant header for those calls, because that header is what makes
  the **administrative** form of the same endpoints reach the tenant the caller
  asked for — stripping it would break reading another tenant's user in order to
  fix reading your own. This SDK was audited for such a workaround and has none:
  `X-Tenant-ID` is set in one place, `rest/AuthInterceptor.java`, whose only
  eligibility test is host-based; no endpoint is special-cased.

- **Issue #395 is settled: the acting-tenant header is `X-Axiam-Tenant`**, and
  §5.2, §5.2.2 and §5.2.3 now name it. The note under 1.0.0-beta05 below
  recorded the contract and the server disagreeing on it; they no longer do, and
  the name this SDK documents was already the server's. §5 rule 2's
  *unconditional* `X-Tenant-ID` is deliberately **not** renamed, and the
  contract now carries a note saying why it must not be: it names the client's
  *constructor* tenant, so folding it into `X-Axiam-Tenant` would override the
  acting tenant on every request an organization-level principal made after a
  switch. Every existing §5 rule 2 send is left exactly as it was.

- **`openapi.json` gained `/api/v1/auth/me`, `/api/v1/auth/password/change` and
  `/api/v1/admin/bootstrap`.** All three were always served and always normative
  in `CONTRACT.md`; they were missing from the generated document only because
  their handlers were never listed in its `paths(…)`. `management-registry.json`
  keeps `operation_count` at **155** — bootstrap is excluded on the §27.0
  boundary — so §27 code generation is unaffected and the generated surface is
  unchanged.

## [1.0.0-beta06] - 2026-08-30

### Changed

- Maintenance release — no notable changes since v1.0.0-beta05.

## [1.0.0-beta05] - 2026-08-30

### Added

- Contract 1.35, carrying 1.34 — service-account RBAC, principal tenant, tenant scope

- **Contract 1.35, which carries contract 1.34 with it.** Nothing had been
  fanned out since 1.33, so this re-vendors `CONTRACT.md`, `openapi.json` and
  `management-registry.json` across both revisions. The registry still holds
  155 operations across 24 namespaces — 1.35 changed only its `spec_digest` —
  so the eight §27 operations below arrived with 1.34 and are new here
  regardless.

- **§27: service accounts as RBAC principals** (contract 1.34) — eight
  generated operations across `RolesApi`, `GroupsApi` and
  `ServiceAccountsApi`. `unassignFromServiceAccount` takes the same optional
  `resourceId` query parameter as the user and group unassign calls: omitting
  it removes the *global* grant specifically, not every grant of that role.

- **§5.2.2/§5.2.3: `PrincipalScope`, reached from `LoginResult.scope()`.**
  Where the signed-in principal lives (`principalTenantId`,
  `principalTenantSlug`, `orgId`) and how far its roles reach
  (`reachableTenantIds`), alongside the tenant being acted on
  (`actingTenantId`).

  Grouped into one record rather than five more `LoginResult` components: that
  record's canonical constructor already gained an arity once, and a type that
  grows a component per contract revision breaks every caller each time. The
  pre-1.34 six-argument constructor is kept as an overload.

  Absent means equal, not unknown — `PrincipalScope`'s compact constructor
  falls `principalTenantId` back to `actingTenantId`, which is exactly right
  against a server that cannot switch the acting tenant. An empty
  `reachableTenantIds` normalises to `null` for the same reason in reverse: an
  empty list would read as "reaches nothing", the opposite of what an omitted
  field means.

### Changed

- **The four completed-login paths share one response reader.** `readJson`
  consumes the body stream, so the §5.2 flag and the §5.2.2 scope cannot be
  read by two passes; `authenticatedFrom` reads it once and also caches the
  principal tenant for `opaqueEnrollmentForSelf`.

### Fixed

- **A registration record for your own password was sealed against the wrong
  tenant.** CONTRACT.md §5.2.2 rule 2: the caller's credentials live in the
  tenant the *account* lives in, not whichever tenant the client is currently
  pointed at, and a record sealed against the acting tenant is refused with
  "the OPAQUE session was issued for a different tenant".

  `opaqueEnrollment` had one behaviour for a method documented for three
  callers — user creation, change-password and reset completion — and only the
  first of those wants the acting tenant. It keeps that behaviour; the new
  `opaqueEnrollmentForSelf` seals against the principal tenant and is what a
  self-service password change must call.

  The two collapse to the same request for every ordinary principal, so this
  only bit an organization-level account that had switched tenant.

- **An empty `tenantScope` is no longer put on the wire.** The server refuses
  `[]` with `400`: an assignment reaching no tenant is a grant that does not
  exist rather than a restriction. `@JsonInclude(NON_NULL)` did not prevent it,
  because `List.of()` is the natural thing to pass for "no tenants named" and
  is not null. The generated records now normalise it to `null` in a compact
  constructor, via a one-field allowlist — elsewhere `[]` means "clear this
  list", and normalising it away would make "remove every entry" inexpressible.

### Note on `X-Tenant-ID` vs `X-Axiam-Tenant`

CONTRACT.md §5.2.2 and §5.2.3 name the acting-tenant header `X-Tenant-ID`, but
the AXIAM server reads **`X-Axiam-Tenant`** (`ACTIVE_TENANT_HEADER` in
`crates/axiam-api-rest/src/extractors/auth.rs`), as do its own tests, the admin
UI, and the `openapi.json` vendored alongside that contract. The server never
reads `X-Tenant-ID` at all.

Documentation updated here names `X-Axiam-Tenant`, because a tenant switch sent
under the other name is not refused — it is ignored, and the request quietly
acts on the principal's own tenant instead. The discrepancy has been reported
upstream; this SDK's existing `X-Tenant-ID` sends are left as they are, being
out of scope for a contract re-vendor.

## [1.0.0-beta04] - 2026-08-28

### Added

- Sigstore signature bundles on the Maven Central release path (H-1)

### Changed

- Attest the published jars, document the Maven Central posture, re-vendor contract 1.33

- **CONTRACT 1.32 — signing in an organization-level principal (§5.2.1).**
  `CONTRACT.md`, `openapi.json` and `management-registry.json` re-vendored from
  the AXIAM server, where the same bug class had made an organization-level
  administrator unable to sign in at all (ilpanich/axiam#388).

  Naming no tenant now resolves the organization's own reserved scope on
  `/auth/login`, `/auth/opaque/login/start`, `/auth/opaque/register/start` and
  `/auth/webauthn/authenticate/discoverable/start`. That reserved tenant's slug
  is `organization`, so this SDK reaches it through the ordinary factory:

  ```java
  AxiamClient.builder(baseUrl, "organization").orgSlug("globex").build()
  ```

  Prefer that over omitting the tenant: §5 rule 2 still requires one on the
  `X-Tenant-ID` header of every request after the login.

### Fixed

- Reject a blank orgSlug instead of sending it as ""

- **`Builder.orgSlug` now rejects a blank slug** (CONTRACT.md §5.1, §5.2.1
  rule 2). `builder(baseUrl, tenantId)` already refused a blank tenant;
  `orgSlug` accepted `""` and put it on the wire.

  An SDK MUST NOT send an empty-string slug. Nothing can carry one, so the
  server resolves nothing — and on `/auth/opaque/login/start` it fails on the
  workspace *before* the tenant's OPAQUE mode is read, so the `404` of §23.4
  rule 10 never arrives, this SDK has no fallback to take, and sign-in fails
  even against a tenant with OPAQUE **disabled**.

## [1.0.0-beta02] - 2026-08-28

### Added

- Contract 1.31 — list search, the truthful resend, organization scope

- **CONTRACT 1.31 — the AXIAM server PR #383 surface.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` re-vendored, and the six things
  they describe implemented.

  - **`search` on all twenty paginated management operations** (§27.4 rule 4).
    A third component on `PageRequest`, not a third argument on twenty generated
    `list` methods, reached through a new `PageRequest.matching(limit, term)`
    factory beside `of(limit)`:

    ```java
    Page<UserResponse> page = client.users().list(PageRequest.matching(50, "ada"));
    List<UserResponse> all  = client.users().listAll(PageRequest.matching(200, "ada"));
    ```

    Putting it on the page request is what makes `atOffset` — and so `listAll` —
    carry the term across the whole walk. A walk that filtered its first request
    and not the rest returns the matches followed by the unfiltered tail, which
    from the caller's side looks like a server bug.

    The server applies it **before** `offset`/`limit`, so `Page.total()` counts
    matches rather than rows. A blank or whitespace-only term is treated as
    unset and sends no `search` parameter, so a box that fires on every
    keystroke does not ask a different question once it is cleared. The server's
    length cap is deliberately **not** copied here: a client-side truncation the
    server would not have made is a silently different query.

    A two-component `PageRequest(offset, limit)` constructor is kept, so a call
    site written against contract 1.30 still compiles.

  - **`AxiamClient.resendOwnVerification()`** and its `…Async` twin (§25.1,
    §25.7) — `POST /api/v1/users/me/resend-verification`, for a caller signed in
    to the account it is asking about. It takes no address, and reports what
    happened: returns for enqueued, `AuthzError` for
    already-verified-or-ineligible, `NetworkError` for the daily limit.

    `resendVerification` still exists and still returns normally whatever
    happens, because it takes an address from an anonymous caller and a truthful
    answer there is an enumeration oracle. Use the new one whenever there is a
    session — a profile page wired to the old one reports success while doing
    nothing, which is the defect the pair exists to separate. This SDK does not
    fall back from one to the other in either direction (§25.7 rule 2).

  - **`LoginResult.organizationLevel()`** (§5.2) — whether the account holds
    grants that apply in every tenant of its organization. Check it before
    offering a tenant switch: an ordinary tenant principal changing
    `X-Tenant-ID` gets a `403`. `false` against a server older than contract
    1.31, which is the safe reading of absent. A five-component `LoginResult`
    constructor is kept alongside the six-component one, so a call site written
    against contract 1.28 still compiles.

  - **`Tenant.kind()` and `TenantKind`** (§27.11) — ordinary tenant or the
    organization's own scope. `null` on a row written before that scope existed.
    Read-only: it is not on `CreateTenantRequest` or `UpdateTenantRequest`.

  - **`MtlsTrustAnchorResponse.trustedAnchors()`** (§27.11) — how many CAs the
    live listener now trusts, when it was reloaded. `null` is **not** zero: it
    means there was no listener to ask, which is the case
    `restartRequired() == true` already reports.

  - **`Certificate.boundServiceAccountId()`** (§27.11) — the service account a
    certificate authenticates, resolved for a whole page in one query by
    `certificates().list()` and `null` on `certificates().get()`. The SDK does
    not issue a second request to fill it in there.

- **The §27 namespace handles now sit directly on the client** — `client.roles()`,
  `client.serviceAccounts().rotateSecret(id)` — which is the form §27.3's Java row
  specifies. `client.management()` still reaches the same 24 handles behind one accessor;
  §27.2 rule 4 makes that the *additional* form ("SHOULD **additionally** be reachable
  behind one accessor"), so shipping only it had the two the wrong way round: the optional
  form present and the one the naming map specifies absent.

  The javadoc on `management()` argued the opposite, citing §27.2. That reading was wrong
  and is corrected: what §27.2 argues against is spreading the 146 *operations* across the
  client — twenty namespaces have a `list` and fourteen a `get`, so flattened they would
  each need a disambiguating prefix. Twenty-four namespace accessors are not that, and
  §27.3's Java row asks for them by name.

  Each direct method forwards to `management()`, so rule 4's "where an SDK offers both, the
  two MUST return equivalent handles" holds structurally rather than by two code paths
  agreeing to stay in step. `ManagementClientAccessorsTest` invokes **all twenty-four** and
  compares the handle type each form returns — a forwarding one-liner is exactly where a
  copy-paste sends one namespace to its neighbour, which compiles and which a sampled test
  would miss — then asserts wire-level equivalence for a representative and for the
  org-scoped case.

- **CONTRACT.md §27 Management API** — `client.management()`, 146 operations
  across 24 namespaces (users, groups, roles, permissions, resources, scopes,
  service accounts, certificates, CA certificates, PGP keys, webhooks, OAuth2
  clients, federation, notification rules, e-mail config, settings, SCIM tokens,
  reactors, WebAuthn policy, audit, privacy, organizations, tenants, platform).

  The models and namespace handles are **generated** by
  `scripts/gen_management.py` from the vendored `management-registry.json` and
  `openapi.json`, and the generated output is committed. A new CI job runs the
  generator with `--check` on every pull request, so the committed surface and
  the vendored contract cannot drift apart. §27.8 requires the generated layer
  to sit on the SDK's existing request path, and it does: all 146 operations
  funnel through one `ManagementTransport`, inheriting §3 CSRF, the §4 cookie
  jar, the §5 `X-Tenant-Id` header, §6 TLS, §16 retry and §19 telemetry by
  construction rather than by 146 opportunities to forget one.

  §27 is the first surface to put a `Sensitive` inside a JSON **request** body,
  which needed a writer that serializes one in the clear. That writer overrides
  `Sensitive`'s own redacting serializer with a Jackson **mixin** rather than a
  module-registered serializer: a class-level `@JsonSerialize` wins over
  `SimpleModule.addSerializer`, so the module form would have sent every
  password and private key to the server as the literal string
  `"[SENSITIVE]"`. Everywhere else `Sensitive` still redacts.

- **The §27.6 declarative layer** — `client.management().manifest()`, with
  `plan` (reads only), `apply` (stops at the first failure, does not roll back),
  derived ordering, and back-reference checking at `build()`.

- **`AxiamClient.resolvedOrgId()` / `resolvedTenantId()`** — the organization and
  tenant UUIDs §27.4 rule 3 interpolates into implicit paths. Public because §27
  also has routes where `{org_id}` / `{tenant_id}` name the entity being
  administered rather than the calling context (`tenants`, and the signing CAs
  under `caCertificates`); those take the identifier as an ordinary argument, and
  without these a caller had no way to pass the same one the implicit routes use.
  Distinct from `tenantId()`, which is the identifier the client was built with
  and is a slug as often as a UUID.

- Three runnable examples: `examples/management-basics`,
  `examples/management-manifest`, and `examples/device-mtls-provisioning` — the
  last being a full operator/device split, minting a Device certificate from the
  tenant's signing CA and then authenticating with it over §6.1 mutual TLS.

### Changed

- Re-vendor openapi.json and management-registry.json from axiam main (#78)

- Re-vendor the contract artifacts: spec digest + §27.10 posture (#76)

- Put the §27 namespace handles directly on the client, per §27.2/§27.3

- Correct the §27.4 rule 7 error table in the docs

- Implement CONTRACT.md §27 Management API

- Re-vendor CONTRACT.md, openapi.json and the §27 registry

- **Generated management enums gained an `UNKNOWN` constant, and no longer throw
  on an unrecognised value** (§27.11 rule 1). A closed enum turns the next
  `kind` or `status` the server adds into a parse error on the *whole* response,
  taking down every record on the page over one field of one of them — including
  the records the caller was after.

  A Java enum constant cannot carry the string it was decoded from, so this one
  does not pretend to: `UNKNOWN.wire()` is the empty string, which no server
  value is. Fifteen of these enums appear in request bodies, and that is what
  makes carrying an unrecognised value back into an update a `400` from the
  server rather than a silent rewrite into a spelling it never used. The
  accessor deliberately does not throw — Jackson calls it on every constant
  while building the deserializer, and a throwing one would break decoding for
  the whole enum, which is the failure this change exists to avoid.

- **`AuthzError` and `NetworkError` are no longer `final`.** §27.4 rule 7
  classifies three statuses *inside* the existing §2 taxonomy rather than beside
  it: `NotFoundError` (404) and `ConflictError` (409) extend `AuthzError`;
  `ValidationError` (400/422) extends `NetworkError`. Each keeps the parent §2
  already gave its status. Every existing `catch` for the base types keeps
  catching the new ones — which is the property the rule is asking for — and
  code that wants the distinction can now ask for it.

- **JaCoCo bundle line-coverage floor raised from 0.93 to 0.95.** The new code
  brought the bundle to ~95.2%; the floor moves with it so the gate keeps
  meaning something.

### Fixed

- **`scripts/gen_management.py` no longer drops a projected list element.** The
  server answers `GET /api/v1/certificates` with `Certificate` plus one resolved
  graph edge, expressed as an `allOf` of the `$ref` and an anonymous object.
  Read as a whole, that composition has no name, so the registry carried a page
  with no element type and the added field reached no record. The generator now
  takes the base name through the `allOf` and folds the projection's added
  fields onto the base record as optional components. (The registry-side half of
  this is AXIAM PR #386.)

### Documentation

- **Corrected the §27.4 rule 7 error table in the README and in this file.**
  Both said `ConflictError` extends `NetworkError`. It does not, and never did:
  the code, the example and `conflictIsNotRetried` all have it under
  `AuthzError`, which is what §27.4 rule 7 specifies — §2 already maps 409 to
  `AuthzError` as "resource-level access denied", and the sub-type keeps that
  mapping rather than re-deciding it. A reader who trusted the old sentence
  would have written `catch (NetworkError e)` around a create and never caught
  the 409. A new test pins the parent of all three sub-types so the prose
  cannot drift from the hierarchy again.

## [1.0.0-alpha44] - 2026-08-25

### Changed

- Re-vendor openapi.json at alpha43 for tenant signing CAs (axiam#379)

- **Re-vendor `openapi.json` at 1.0.0-alpha43** for AXIAM server PR #379, which
  adds **tenant signing CAs**: an intermediate CA created beneath one of the
  organization's CAs and scoped to a single tenant, so a tenant's user, service
  and device certificates chain through a CA that can be revoked, rotated or
  handed to a different operator without redistributing the anchor the rest of
  the estate trusts. `CONTRACT.md` and `proto/` were untouched by that PR and are
  already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto any `/api/v1/organizations/{org_id}/...` CA route — and this SDK
  models none of the schemas below, so nothing here gains, loses, or changes a
  symbol. The spec is vendored so what this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - **`POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`**
    (`generate_intermediate`) — create a tenant signing CA under an organization
    CA, with AXIAM generating the key. Returns `GeneratedCaCertificate`; the
    private key comes back exactly once, and not at all under `vault_pki`, where
    it was born inside Vault and no API exports it.
  - **`GET .../signing-cas`** (`list_intermediates`) — a paginated list of one
    tenant's signing CAs.
  - **`POST .../signing-cas/sign-csr`** (`sign_intermediate_csr`) — the BYOK
    counterpart: sign a PKCS#10 CSR produced elsewhere, so the private key never
    reaches AXIAM at all. The response carries no `private_key_pem` because there
    is none to carry.
  - **`CaCertificate` gains two nullable fields** — `tenant_id`, the tenant a CA
    signs for, and `parent_ca_id`, the CA in the organization that signed it.
    Both are absent for an organization-level CA, which is the trust anchor and
    the only kind that existed before this change.
  - **Four new schemas**: `CreateIntermediateCa`, `CreateIntermediateCaRequest`,
    `SignIntermediateCsr` and `SignIntermediateCsrRequest`.

  The spec version moves from **1.0.0-alpha40** to **1.0.0-alpha43**; the
  intervening alpha41 and alpha42 releases changed nothing in it but that string.

## [1.0.0-alpha43] - 2026-08-24

### Added

- Run the suite on JDK 25 alongside the 21 floor (#70)

- **JDK 25 is now a CI-run runtime.** `mvn test` runs on JDK 21 **and** JDK 25.
  `maven.compiler.release` stays 21 on both legs, so the 25 leg compiles to
  Java 21 bytecode with JDK 25's compiler and then executes it on a JDK 25
  runtime — which is the situation every consumer is in when a jar built in CI
  lands on whatever JDK the production base image ships, and which a single-JDK
  build cannot exercise at all.

- **`io.axiam.sdk.SupportedVersions`** — `MIN_JAVA_RELEASE` and
  `NEWEST_TESTED_JAVA`. The bytecode level takes care of the lower bound by
  itself (an older JVM fails with `UnsupportedClassVersionError`), but nothing
  records the upper one: release-21 class files load on any later JVM whether
  or not anybody ever ran them there.

- **`VersionPolicyTest`** — a conformance test for the support policy, binding
  `maven.compiler.release`, the CI matrix and both constants together. It also
  asserts `SupportedVersions` is not instantiable, which keeps the new class at
  100% coverage rather than costing the jacoco gate two uncovered lines.

- **`examples/version-compatibility`** — a runnable preflight reporting the
  running JVM against the declared range.

- **A "Supported Java versions" section in the README.**

### Changed

- Bump the minor-patch group with 9 updates

- Bump the minor-patch group

- **The gating CI matrix is floor + newest (JDK 21, JDK 25)** rather than a
  single JDK. `maven.compiler.release` is **unchanged at 21**, so the published
  bytecode level is identical and no consumer loses a runtime they had before.
  The other CI jobs (javadoc gate, signed verify, gRPC codegen, BOM validate,
  Spring Boot example) stay on JDK 21 — they check artifacts and source, not
  runtime behaviour.

## [1.0.0-alpha41] - 2026-08-24

### Added

- Honour `mode` when KE2 fails (CONTRACT §23.4 rule 7)

### Changed

- Re-vendor openapi.json for the vault_pki CA custodian (axiam#368)
- Re-vendor CONTRACT.md at 1.29 and openapi.json at alpha40

## [1.0.0-alpha40] - 2026-08-23

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha39.

## [1.0.0-alpha39] - 2026-08-23

### Changed

- Re-vendor CONTRACT.md for the §14.1 anchor repair
- Claim §20, which this SDK has shipped since contract 1.10
- Re-vendor openapi.json at 1.0.0-alpha38

## [1.0.0-alpha38] - 2026-08-22

### Changed

- Re-vendor CONTRACT.md at 1.28
- Add WebAuthn, account lifecycle and PAR (CONTRACT §24–§26)

## [1.0.0-alpha37] - 2026-08-21

### Changed

- Bump org.bouncycastle:bcprov-jdk18on from 1.83 to 1.84

## [1.0.0-alpha34] - 2026-08-21

### Added

- Replace SRP-6a with OPAQUE (RFC 9807), CONTRACT §23

- CONTRACT.md §24 — WebAuthn / passkeys relying-party layer
  (`io.axiam.sdk.webauthn`): the six wire operations, the two distinct
  authentication ceremonies, and §24.6a's JSON bridge, which lets an Android
  app pass Credential Manager's `requestJson`/`registrationResponseJson`
  straight through without this artifact gaining an Android dependency.
  §24.6b's linked-API helper is deliberately absent — the JVM has no
  authenticator, and §24.6b rule 2 forbids emulating one in software.

- CONTRACT.md §25 — account lifecycle and MFA enrolment
  (`io.axiam.sdk.account`): voluntary and forced TOTP enrolment, email
  verification, and the password-reset triple including the `reset/context`
  call a tenant with §23 enabled requires before a new password can be built.

- CONTRACT.md §26 — Pushed Authorization Requests, RFC 9126 (`oidcPar`,
  `oidcParAsync`, `PushedAuthorizationRequest`). Required for a FAPI 2.0
  client, which cannot authorize any other way (§21.1).

- `examples/webauthn-passkeys`, `examples/account-lifecycle` and
  `examples/par-login`.

- `io.axiam.sdk.opaque.OpaqueMode` — the tenant `opaque_mode` a `login/start`
  response reports, read from a field that is optional on the wire and whose
  absence, per §23.4 rule 7, reads as `required`.

### Changed

- Link to the AXIAM platform documentation site

- Re-vendor openapi.json at alpha32 (#61)

- **Re-vendor `openapi.json`** for AXIAM server PR #368, which adds a third CA
  key custodian, `vault_pki`, having HashiCorp Vault's PKI secrets engine
  generate the CA key inside Vault and sign on AXIAM's behalf. The spec version
  is unchanged at **1.0.0-alpha40**; `CONTRACT.md` and `proto/` are untouched by
  that PR and are already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto `/api/v1/organizations/{org_id}/ca-certificates`, and this SDK
  models none of the five schemas below — so nothing here gains, loses, or
  changes a symbol. It is vendored so the spec this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - `CaCertificate` gains a nullable `chain_pem`: the issuers above
    `public_cert_pem`, concatenated PEM, nearest issuer first and the root last.
    Absent for a CA that is its own root, which is every CA AXIAM generated
    before this. Present for a `vault_pki` CA, where it is the only copy of the
    root certificate anything outside Vault will ever see.
  - `CaCertificate.public_cert_pem` is now documented as the certificate that
    *signs*, which under `vault_pki` custody is the intermediate rather than the
    root beneath which it was created. The field itself is unchanged.
  - `GeneratedCaCertificate.private_key_pem` is **no longer required**. Under
    `vault_pki` custody the key is born inside Vault and no API exports it, so
    there is nothing to return. The field is omitted rather than sent as `null`,
    which keeps a client that has always read it working unchanged against every
    custodian that does produce a key.
  - `GeneratedCertificate` gains a nullable `chain_pem`, present only when the
    signer returned one — the `vault_pki` case, where the root's certificate
    exists nowhere a client could fetch it from.
  - `CreateCaCertificate` and `CreateCaCertificateRequest` gain the optional
    `issue_from_root`, `intermediate_subject` and `intermediate_validity_days`.
    All three are `vault_pki`-only and ignored by every other custodian.
    `issue_from_root` defaults to off: a root that signs only one intermediate
    can have that intermediate revoked and replaced without redistributing the
    trust anchor, and a root that signs leaves directly cannot.

- **`loginOpaque` now honours the `mode` the `login/start` response carries
  (contract 1.29, §23.4 rule 7).** A `KE2` that does not open still sends no
  `KE3` — that part is unchanged — but what follows now depends on `mode`,
  and on nothing else. Under `"optional"` the SDK retries over
  `POST /api/v1/auth/login` with the same credentials and returns that call's
  outcome; under `"required"`, and for any response carrying **no** `mode`
  field (a server older than it), the failure stays an `AuthError` and no
  plaintext retry is made. An unrecognised value reads as `required`, failing
  closed.

  This is a behaviour change for `optional` tenants, and the reason it is
  needed is that `optional` is the mid-migration state: every account has no
  registration record the moment an operator enables OPAQUE, and acquires one
  only as its password is next set, so reporting the failed exchange as final
  locked out every user of such a tenant. `mode` is **not** downgrade
  protection and this SDK does not present it as such — a hostile server
  wanting the plaintext could answer `404` and get a fallback whatever it puts
  there; what closes that is `required`, server-side. `404` handling is
  untouched: a tenant with OPAQUE disabled is still the distinguishable
  `NetworkError`, never a credential failure.

- Re-vendored `CONTRACT.md` at **contract 1.29** and `openapi.json` at
  **1.0.0-alpha40**.

- Re-vendor `CONTRACT.md`. Repairs §14.1's link to the `device_login` heading,
  which dropped a hyphen the em dash leaves behind and so rendered as a link
  that went nowhere; the same heading's other two links were already correct.
  Link target only — no normative change and no contract-version bump.

- **Conformance statement now names §20.** The UMA 2.0 Protection API and ticket
  grant — all seven §20.1 canonical operations — have been on `AxiamClient` since
  contract 1.10 and are documented in the README body; the headline statement had
  never been widened to say so.

- Re-vendor `openapi.json` at **1.0.0-alpha38**. The server registered the four
  GDPR data-subject endpoints (`POST /api/v1/account/export`,
  `GET /api/v1/account/export/{token}`, `POST /api/v1/account/delete`,
  `GET /api/v1/auth/account/delete/cancel`), taking the document to 181
  operations across 121 paths. Purely additive, and no SDK surface changes with
  it: nothing in this repo is generated from the spec, so the cross-repo
  artifact-drift gate was the only thing reporting `STALE`.

- `LoginResult` gained `mfaSetupRequired` and `setupToken` for §25.2 rule 1's
  third login outcome. Additive: the three-argument constructor still compiles
  and answers `false` for the new flag. Callers that branch only on
  `mfaRequired()` should still add the new branch — a tenant that turns on
  required MFA will start returning it, and ignoring it reports a successful
  login that has no session.

- `OidcConfiguration` gained `pushed_authorization_request_endpoint`. Positional
  construction of the record changes arity; the parsed-from-discovery path does
  not.

- Re-vendored `CONTRACT.md` and `openapi.json` at contract 1.28.

### Fixed

- Build the KSF before spending the exchange's state handle

## [1.0.0-alpha33] - 2026-08-21

### Added

- OPAQUE (RFC 9807) login and enrolment (CONTRACT §23): `loginOpaque`,
  `loginOpaqueAsync`, `opaqueEnrollment` and `opaqueAvailable` on
  `AxiamClient`, plus the new `io.axiam.sdk.opaque` package.
- `examples/opaque-login`.
- `net.java.dev.jna:jna` as an **optional** dependency. It binds
  `libaxiam_opaque_ffi`; a consumer whose tenant does not use OPAQUE does not
  receive it transitively and does not need it.

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha31.
- Re-vendor `openapi.json` at **1.0.0-alpha32**, matching the server. The
  content was already byte-identical in every path and schema; only
  `info.version` differed, which is what the cross-repo artifact-drift gate
  reports as `STALE`.
- **BREAKING** — the OPAQUE protocol is NOT implemented in this SDK. CONTRACT
  §23.1 forbids it, so the client half is a JNA binding to
  `libaxiam_opaque_ffi` — the same implementation the AXIAM server links,
  published as a per-platform asset on the axiam release page rather than on
  Maven Central. Put it on `java.library.path` or set
  `-Daxiam.opaque.library=` / `AXIAM_OPAQUE_LIBRARY`.
- **BREAKING** — `opaqueAvailable()` can genuinely return `false`, where
  `srpAvailable()` was hard-coded `true` on the JVM. Both JNA and the shared
  library are optional and independently absent-able. Code that ignored
  `srpAvailable()` must not ignore this one.
- `opaqueEnrollment` performs I/O, where `srpEnrollment` did not: OPAQUE's
  envelope is sealed under the server's oblivious PRF, so there is no offline
  computation that produces a valid record. It also drops the `identity`,
  `group` and KDF arguments — a record binds to a credential identifier the
  server chooses, and the key-stretching parameters are the server's.
- Failure taxonomy for the OPAQUE path: a tenant with OPAQUE disabled, an
  absent library, and a key-stretching function this build cannot perform are
  all `NetworkError` (a caller can fall back, or an operator can act);
  everything else is `AuthError` and must NOT be retried over `login()`
  (§23.4 rule 7).

### Removed

- **BREAKING** — SRP-6a. `loginSrp`, `loginSrpAsync`, `srpEnrollment`,
  `srpAvailable`, the whole `io.axiam.sdk.srp` package, `srp-test-vectors.json`
  and `examples/srp-login` are all gone. AXIAM's server-side SRP endpoints are
  removed in the same release, so keeping the client would leave methods that
  only ever return 404.

### Fixed

- OPAQUE: a refused key-stretching function no longer strands the exchange's
  native state handle. `finish()` spent the handle before building the KSF, so
  an unrecognised function or an out-of-band cost left it out of its one-shot
  slot and unreachable by `close()` or the `Cleaner` — a leaked Rust allocation
  once per login attempt against a misconfigured tenant. The KSF is now built
  first, so a refusal leaves the exchange intact: it is released normally, and a
  caller who fixes the parameters can retry.

## [1.0.0-alpha31] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha30.

## [1.0.0-alpha30] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha29.

## [1.0.0-alpha29] - 2026-08-20

### Added

- SRP-6a login client (CONTRACT §23) (#57)

## [1.0.0-alpha28] - 2026-08-19

### Changed

- Re-vendor openapi.json at 1.0.0-alpha27 (#56)
- Bump org.junit.jupiter:junit-jupiter

## [1.0.0-alpha27] - 2026-08-17

### Added

- ReactorConnections — enforce §8b instead of documenting it
- §22.14 declarative reactor handler binding — ReactorHandlers
- **`ReactorConnections` — CONTRACT.md §8b enforced rather than described.**
  `ReactorServeOptions.builder(channel, …)` takes an already-open channel, and
  §8b's requirements travelled with it as a javadoc sentence: "its connection
  MUST have been opened over `amqps://` with a trusted CA". A javadoc MUST is a
  note to whoever reads the javadoc — a caller who built a `ConnectionFactory`
  from an `amqp://` URI got a working reactor, no warning, and
  signed-but-readable token decisions on the wire.

  `ReactorConnections.connectionFactory(...)` refuses every scheme but
  `amqps://` (rules 1 and 5, with no loopback exception and no pass-through for
  a URI that will not parse), takes a CA bundle for a privately issued broker
  certificate (rule 2), takes a client certificate/key pair for mutual TLS
  (rule 3, all-or-nothing), and enables hostname verification explicitly —
  the RabbitMQ Java client leaves that **off** by default. There is no
  verification-skip argument under any name (rule 4).

  It is deliberately the twin of the Kotlin SDK's `reactorConnectionFactory`:
  two SDKs on the same RabbitMQ client should not disagree about what a reactor
  may connect to. `ReactorServeOptions` still accepts any channel — enforcing at
  construction cannot retroactively constrain one somebody else opened.

- `io.axiam.sdk.internal.TlsSupport`, the PEM-to-`SSLContext` plumbing behind
  the above. Equivalent private copies already exist in `AxiamClient` (§6) and
  `grpc.AuthClientInterceptor`, each with its own nested
  `CompositeX509TrustManager`; adding a third inside the reactor package would
  have been the smaller diff and the worse outcome, since independent
  implementations of certificate verification drift invisibly. Folding the two
  existing transports into it changes established §6/§6.1 behaviour and is left
  to its own change.

### Changed

- Re-vendor CONTRACT.md 1.23 (§8b rules 7 and 8)
- Re-vendor openapi.json for the SCIM provisioning-token endpoints
- Re-vendor CONTRACT.md 1.22 from the server repo
- Re-vendor `openapi.json` at 1.0.0-alpha27 — the copy was pinned at alpha26 and
  failing the cross-repo artifact-drift gate

## [1.0.0-alpha25] - 2026-08-16

### Added

- Adopt CONTRACT §11.2 rule 9 reason accessor (SDK-Q10)
- Ship the §22 reactor runtime (R2.5)
- Extend §10.1 rule 9 for DPoP and implement §21.7.2 (#48)
- SubjectTokenType is required (contract 1.13)
- §15.7 — external-IdP subject tokens at the exchange (X4)
- §20.3 — emit a UMA challenge from the §11 interceptor (#42)
- §20 — UMA 2.0 Protection API and ticket grant
- Report a clamped decision-memo TTL (contract 1.9, §19.2 rule 6)
- §17 memo, §18 close(), §19 telemetry, §16.6 switch (D5)
- Device grant, token exchange, logout helpers; re-vendor (D6)
- **CONTRACT.md §22 — the reactor runtime (`io.axiam.sdk.reactor`).** A reactor is
  an external process subscribed to named hook events on the AMQP bus, answering
  allow / deny / mutate inside a timeout the server declared.
  `ReactorServer.reactorServe(options)` consumes the **server-declared** queue,
  verifies each event under §8 v2 (key version, MAC, freshness, nonce, in that
  order) before the handler sees it, and signs the reply with the same tenant
  subkey.

  The canonicalization difference that costs a day if it is not stated: a reactor
  body is signed with `hmac_signature` **present and set to `null`**, where §8's
  own two message types omit it. `ReactorProtocol` is the only place that rule
  lives, and `ReactorVectorTest` proves it byte-for-byte against the
  server-generated §22.13 vectors — canonical bytes, MAC, the omission of
  `reason`/`patch` when absent and of `require_mfa` when false, the
  `nonce_binding` pair, the `correlation_replay` refusal, and the topology
  strings.

  Four rules are structural rather than documented. The runtime declares no
  exchange, queue or binding (asserted against the AMQP client's own calls); a
  handler that throws produces **no reply** rather than a synthesized `allow`, so
  the operator's `failure_policy` still decides; a patch is sent **unfiltered**,
  because dropping a forbidden key would leave the author believing it was set;
  and a reply is abandoned rather than published after `timeout_ms` has elapsed.
  `ReactorDecision` is a sealed hierarchy in which `allow` cannot carry a patch
  and `mutate` cannot be empty, and `ReactorListener` returns `void`, so a
  listener cannot publish a reply at all.

  §22.7 is honoured as the MUST NOT it is: `authz.check`, `authz.check_batch` and
  `token.introspect` are absent from `ReactorEvents.REGISTRY` and from every
  constant this SDK exposes, asserted against the list rather than a comment, and
  no interceptor equivalent is offered for them anywhere.

  Interacts with the existing D5 surfaces as they already work: `close()` is
  §18-deterministic (cancel, drain, idempotent), §19 emits one
  `RequestStart`/`RequestEnd` pair per dispatch with the event name as the path
  template, the signing key is wrapped in `Sensitive` per §22.12, and §16 retry
  deliberately does **not** apply to a reply — a correlation is single-use, so a
  resend could only add load to a server that has already moved on.

  `io.axiam.sdk.amqp.NonceStore` becomes public (it was package-private): §22
  needs the same replay gate, and two implementations of one security control is
  one too many. Additive; no existing signature moves.

- **CONTRACT.md §10.1 rule 9 extended for DPoP, and §21.7.2 proof verification
  implemented (contract 1.16/1.17).**

  `JwksVerifier.verifyTokenBinding(claims, PresentedProofs)` applies the full
  ten-row rule against a certificate thumbprint, a verified DPoP key thumbprint,
  or **both**. A `cnf` naming both methods is a **conjunction** — satisfying only
  the more convenient one is not compliance — and a `cnf` naming nothing this SDK
  can check (including an *empty* one, which is how proto3 delivers an empty
  `CnfClaim`) is refused rather than read as unbound. `verifyCertificateBinding`
  remains for certificate-only transports and now **refuses** a DPoP-bound or
  both-bound token rather than ignoring the half it cannot check.

  New `DpopVerifier` implements all ten §21.7.2 checks and returns the proof
  key's RFC 7638 thumbprint, so a value passed to `PresentedProofs` could only
  have come from a proof that verified. `DpopVerifier.InMemoryJtiStore` covers
  check 8 for a single JVM; the `JtiStore` argument is required, not optional,
  because there is no safe default that skips replay tracking.

  Two design points: the JWS verifier is chosen from the embedded key's own type
  so an HMAC verifier is never reachable (the test runs the real
  public-key-as-HMAC-secret forgery), and the `jti` is claimed **last**, so a
  stream of invalid proofs cannot burn `jti` values out of the store and deny
  service to valid ones.

  Not a breaking change: an unbound token is still accepted with no certificate
  and no proof, asserted directly by the first test in the new group.

- **CONTRACT.md §10.1 rule 9 — sender-constrained (certificate-bound) access tokens**
  (contract 1.15, RFC 8705 §3 / RFC 7800). A token carrying `cnf` is **not** a bearer
  token; accepting one without proving the caller holds the named key converts it back
  into one.
  - `JwksVerifier.verifySenderConstrained(token, expectedTenantId, presentedThumbprint)`
    — the guard entry point for a resource server that accepts bound tokens.
  - `JwksVerifier.verifyCertificateBinding(claims, presentedThumbprint)` — the rule,
    standalone.
  - `JwksVerifier.certificateThumbprintS256(byte[] der)` — RFC 8705 §3.1 `x5t#S256`:
    base64url, **unpadded**, SHA-256 over the DER certificate. Under a servlet container,
    feed it `X509Certificate.getEncoded()` from
    `jakarta.servlet.request.X509Certificate`.

  **Not a breaking change, and it does not make certificates mandatory.** An *unbound*
  token is still accepted with or without a certificate.

  `verifyAccessToken` deliberately does **not** apply rule 9: it has no transport to ask
  for a peer certificate. The thumbprint must come from the transport, never from a
  caller-settable header. A `cnf` naming an unimplemented method is **rejected**, never
  read as "unconstrained".

- **CONTRACT.md §21** — the FAPI 2.0 posture as an SDK sees it. Only rule 9 is normative
  for this SDK.
- **§15.7 external-IdP subject tokens (X4).** `tokenExchange` can now exchange a token minted by
  a trusted external IdP — a partner's Entra, Okta or Keycloak — for an AXIAM token scoped to
  what the resolved AXIAM user may actually do. No new operation: a new eight-argument
  `OidcOperations.tokenExchange` overload taking `subjectTokenType`, plus the public
  `OidcOperations.ACCESS_TOKEN_TYPE` / `JWT_TOKEN_TYPE` constants.

  (This shipped as a source- and binary-additive overload with an `…:access_token` default;
  contract 1.13 removed both the default and the overload — see *Changed* above.)

  **The type is the caller's to name, never the SDK's to guess.** §15.7 forbids inspecting the
  subject token to pick it, because which kind of token you hold is something only you know and
  a wrong guess is the difference between a request that is refused and one that is silently
  reinterpreted. A JWT-shaped subject token does **not** change what is sent, which is asserted
  by a test.

  Also asserted: an `actorToken` alongside an external subject token surfaces `invalid_request`
  with no retry and no request rewriting; a refused refresh or ID token type is never retried as
  a different type; the one normative description — `the subject token's issuer is not
  configured for token exchange`, meaning *fix the AXIAM trust config* rather than *fix your
  token* — reaches the caller intact; and nothing re-exchanges an exchanged token, which both
  server paths refuse because exchanges do not compose.

  `CONTRACT.md` and `openapi.json` re-synced from `ilpanich/axiam@main` (contract 1.10 → 1.12
  plus §15.7), which also brings contract 1.11's lifted §12.6 deferral, contract 1.12's
  `/oauth2/*` error rows dispatching on the `error` field at any status, and the
  `TokenExchangeTrust` schemas behind the X4 provider configuration.

- **§20 UMA 2.0 — Protection API and ticket grant (contract 1.10).** New `OidcOperations`
  methods on `AxiamClient`: `umaRegisterResource` / `umaReadResource` / `umaUpdateResource` /
  `umaDeleteResource` / `umaListResources`, `umaRequestTicket`, `umaExchangeTicket`, plus the
  `ResourceSet` / `RequestedPermission` / `RptPermission` / `RequestingPartyToken` records and
  `UmaChallenge` with its static `parse` / `header` helpers.

  Two behaviours are load-bearing rather than incidental, and both are asserted by counting
  requests. **`umaExchangeTicket` never retries** — the one documented exception to the §16
  retry policy, because a ticket is consumed before the request is evaluated, so a retry
  cannot succeed and under concurrency is exactly the second redemption that
  ilpanich/axiam#302's measured residual describes. And **`UmaChallenge.parse` does not
  exchange the ticket it parsed**: the `as_uri` names an authorization server the caller has
  not chosen to trust.

  The PAT is an explicit first argument on every Protection API call rather than being taken
  from the client's session, because that session is usually a *user* session and a ticket
  binds to a `client_id`.

  `access_denied` on the ticket grant arrives as **403** (UMA 2.0 §3.3.6), unlike RFC 8628's,
  which is a 400. It is mapped to `OAuthProtocolError` by a mapper local to this grant rather
  than by widening `ErrorMapper`'s 400/401 rows — an ordinary REST 403 still maps to
  `AuthzError`, unchanged.

- **§20.3 challenge emission from the §11 interceptor.** `AxiamAuthorizationInterceptor`
  gains a second constructor taking a `UmaChallenger` (realm, `as_uri`, PAT, client); with
  one, an `@AxiamRequireAccess` denial mints a permission ticket for the action that was
  refused and returns it as `WWW-Authenticate: UMA` alongside the unchanged 403 body.

  It is **opt-in** because emitting a challenge means minting a credential: an interceptor
  that did it by default would turn every unauthorized request into a Protection API call,
  which is a denial-of-service amplifier pointed at your own authorization server. And a
  **minting failure is not an escalation** — an expired PAT or an unreachable Protection API
  still yields the plain 403, never a 500 and never an allow. The requested scope is the
  AXIAM *action*, so the ticket asks for exactly the authority just refused and the engine's
  deny rules keep applying to whatever RPT comes back.

  Paired with `examples/uma-resource-server` and `examples/uma-client`, which demonstrate
  both halves: emitting the challenge, and consuming it — including the trust decision §20.3
  keeps in the caller's hands rather than auto-exchanging against whatever host a 403 named.

- **§18 `AxiamClient.close()` semantics** — idempotent via `compareAndSet` (a concurrent
  double-close does the work once), clears the memo, and use-after-close throws `NetworkError`
  rather than silently reconnecting. It does **not** log out and never reaches the network:
  the server-side session outlives the client object, and a `close()` that logged out would
  end every user's session on each deploy.
- **§19 telemetry hooks** — `Builder.telemetryHook(...)`, the **sealed** `TelemetryEvent`
  hierarchy (`RequestStart`, `RequestEnd`, `Retry`, `Refresh`) and `examples/telemetry-hook`.
  A throwing hook cannot fail the operation that fired it, and no event payload can carry a
  token. One request pair per *attempt*.
- **§17 decision memo — opt-in, off by default** — `Builder.decisionMemoTtl(...)`, clamped to
  `DecisionMemo.MAX_TTL` (5 s), thread-safe. Allows and denies memoized identically, failures
  never memoized, cleared on any credential change.
  **Reads-your-own-writes is not guaranteed.**
- `Builder.retryDisabled()` (§16.6). No builder method for the attempt cap, base or delay
  cap: §16.1 forbids raising them.
- `Retry.withRetry` gains an attempt-aware overload that passes the 1-based attempt to the
  operation and emits the §16.5 retry event.

### Changed

- Re-vendor CONTRACT.md 1.19, openapi.json and proto/ from main (R5.8) (#50)
- R5.7: OIDC/SSO conformance follow-ups (F-12, F-13, F-15, F-17) (#49)
- Contract 1.15 — §10.1 rule 9, sender-constrained access tokens (#47)
- Add the §20.7 required timeout assertion
- Retire the "measured residual" justification (contract 1.14)
- Re-sync to contract 1.14 (#302 closed)
- **Re-sync vendored `CONTRACT.md` / `openapi.json` to contract 1.15.**
- **Re-sync vendored `CONTRACT.md` to contract 1.14** — documentation only, no code change.
  §20.2 rule 6 (a permission ticket MUST NOT be retried) cited a "measured residual
  (ilpanich/axiam#302) … roughly 1 in 640" as its second reason. That residual is closed: the
  server now decides the ticket race with a transaction its storage engine arbitrates plus a
  redemption nonce read back after the commit. **The rule is unchanged, and this SDK's
  behaviour is unchanged** — `uma_exchange_ticket` stays excluded from every automatic retry
  path. What changed is the reasoning: the first reason (a spent ticket makes the retry
  useless) always stood alone, and the second now rests on what an SDK can actually know —
  it is talking to a server whose storage engine it cannot attest, and the guarantee is
  conditional on that engine being persistent.
- **BREAKING (contract 1.13): `tokenExchange`'s `subjectTokenType` is now required**, and the
  seven-argument overload that defaulted it is **removed**.

  It shipped as a `default` method delegating with a `null` type — which satisfied §15.7's
  "never inspect the subject token" while leaving the rule it serves unenforced: an overload
  that fills the argument in *is* a default the SDK applies whenever the caller says nothing.
  §15.1 now makes it required, so the overload had to go rather than be deprecated: it was the
  default, in method form.

  The one-argument convenience `tokenExchange(Sensitive)` becomes
  `tokenExchange(Sensitive, String)` for the same reason — it was the shortest path to the very
  default being removed, since a caller reaching for the convenience form would have had the
  type chosen for them.

  Java cannot demand a non-null argument at compile time, so the demand lands at the call:
  `null` or blank throws `AuthError` **client-side, with no wire call** — not even discovery —
  naming the argument and both constants.

  **Migration** — one argument, naming what you were previously getting by silence:

  ```java
  ExchangedToken exchanged = client.tokenExchange(
          Sensitive.of(userToken),
          OidcOperations.ACCESS_TOKEN_TYPE,   // <- add this
          null, List.of("orders:read"), "orders-service", null, null, null);
  ```

  Implementors of `OidcOperations` other than `AxiamClient` lose an inherited method and must
  implement the eight-argument form.

  This closes a gap rather than opening one: `subject_token_type` has always been required *on
  the wire*, and the SDK was covering for that with a constant which stopped being the only
  legal value when X4 landed.
- Re-vendored `CONTRACT.md` at **1.8.2**. `openapi.json` unchanged — docs-only contract revs.
- `login`, `verifyMfa`, `refresh` and `logout` clear the decision memo (§17.1 rule 9) and
  reject after close (§18.1 rule 4).

### Fixed

- Reattach oidcClockSkew's javadoc, orphaned by the D5 builder methods

### Notes

- §16's arithmetic is **unchanged**: this SDK's policy was already conformant, and of the
  five SDKs that had invented one it was the only one that got both full jitter and
  `Retry-After`-as-a-floor right. The contract adopted its parameters.

## [1.0.0-alpha24] - 2026-08-04

### Added

- Apply the full CONTRACT §10.1 local-verification set
- Add HMAC-SHA256 webhook signature verifier (CONTRACT.md §13)
- Add `io.axiam.sdk.webhook.AxiamWebhooks.verify` — HMAC-SHA256
  webhook-signature verification with a two-sided freshness window
  (CONTRACT.md §13, T-145)
- `JwksVerifierLocalVerificationSetTest` and two new
  `AxiamAuthenticationFilterTest` cases cover the complete §10.1 required
  negative set (expired, no `exp`, non-numeric `exp`, future `nbf`, different
  tenant, no `tenant_id`, `alg: none`, HS-signed token bearing an EdDSA kid)
  plus issuer/audience mismatch cases, each with a non-vacuity positive. One
  test pins nimbus's null-expiry-for-absent-`exp` behaviour so a future
  library change surfaces loudly instead of leaving dead defensive code.

### Changed

- Device (mTLS) tokens now carry aud=axiam:m2m (#36)
- Service accounts can use login_client_credentials (#35)
- Bump the minor-patch group with 5 updates
- Bump actions/setup-java from 5.6.0 to 5.7.0
- Bump coverallsapp/github-action from 2.3.7 to 2.3.8

### Changed — BREAKING

- **Local token verification now applies the complete CONTRACT.md §10.1
  minimum local-verification set.** `AxiamAuthenticationFilter` — the §10
  Spring Boot guard, and the only place this SDK turns a token into an
  identity without asking the server — routes through a single new entry
  point, `JwksVerifier.verifyAccessToken(token, configuredTenantId)`. This
  **tightens acceptance**; tokens the AXIAM server mints are unaffected (they
  always carry `exp` and never a future `nbf`), but a guard fed tokens from
  another signer sharing the organization-wide JWKS may start rejecting what
  it previously accepted. That is the intent.

  What changed in behaviour:

  - **`exp` is now REQUIRED (§10.1 rule 2).** The filter previously ran
    `if (expiration != null && expiration.before(new Date()))`, so a
    signature-valid token carrying **no** `exp` — a permanent credential — was
    accepted. This is the SEC-080 defect and nimbus-jose-jwt does not close
    it: `JWTClaimsSet` accessors are pure getters, so `getExpirationTime()`
    simply returns `null` for an absent claim and nothing in the library
    objects. (nimbus *does* reject a wrong-typed `exp` — a string, a boolean —
    at `getJWTClaimsSet()` parse time; that path is now covered by tests.)
  - **`nbf` is now honoured (§10.1 rule 3).** It was not checked at all
    before: a token that had not yet become valid was accepted.
  - **A null or blank configured tenant now fails closed (§10.1 rule 4)**
    instead of being compared against and quietly mismatching.
  - **`iss` and `aud` are checked when configured (§10.1 rules 5-6).** Both
    are new, **optional, and unset by default** — no issuer or audience is
    ever assumed or hardcoded, so a deployment that configures neither sees
    no change from these two rules. Configure them via the new
    `JwksVerifier.LocalVerificationPolicy` record or the new optional
    `axiam.expected-issuer` / `axiam.expected-audience` Spring properties.
    `JwksVerifier.RECOMMENDED_RESOURCE_SERVER_AUDIENCE` (`"axiam:user"`) is
    exposed for guards fronting a user-facing resource server.
  - **Clock skew is now a named, bounded constant (§10.1 rule 7).** Rules 2
    and 3 allow `JwksVerifier.DEFAULT_CLOCK_SKEW_SECONDS` (60 s, the
    RECOMMENDED value) of leeway, overridable via the policy record or the
    new `axiam.clock-skew-seconds` property but hard-bounded by
    `MAX_CLOCK_SKEW_SECONDS` (300 s) — an out-of-range value throws
    `IllegalArgumentException` at construction rather than silently widening
    acceptance. Previously there was no leeway at all, so a token within 60 s
    of expiry that used to be rejected on a skewed clock is now accepted.
  - **The `alg` pin is now explicit rather than incidental.**
    `verifySignatureOnlyUnchecked` reads `alg` off the raw JOSE header before
    any JWS parsing, so `alg: none` is rejected by the EdDSA allowlist itself
    instead of relying on nimbus's parser refusing the header shape. The
    parsed-header check is retained as a second assertion.

- **`JwksVerifier.verify(String)` has been renamed to
  `JwksVerifier.verifySignatureOnlyUnchecked(String)`** (source-breaking for
  anyone who called it directly). Its behaviour is unchanged: it verifies the
  EdDSA signature and *nothing else*. §10.1 permits such a raw primitive but
  requires its name to make the omission obvious at the call site and forbids
  it being the documented guard entry point — `verifyAccessToken` is now that
  entry point.

- `AxiamAutoConfiguration.axiamAuthenticationFilter(...)` gained three
  parameters (`axiam.expected-issuer`, `axiam.expected-audience`,
  `axiam.clock-skew-seconds`). All three properties are optional with
  defaults, so no `application.properties` change is required; only direct
  Java callers of the bean factory method are affected.

### Changed — BREAKING (configuration)

- **`JwksVerifier.MAX_CLOCK_SKEW_SECONDS` lowered 300 → 60 (§13.4 observation 5).**
  The old ceiling satisfied CONTRACT.md §10.1 rule 7 — it was named and bounded —
  but it was 5× the RECOMMENDED leeway and 5× what every sibling SDK fixes its
  value at, so an operator could widen the acceptance window on an expired token
  to five minutes and still be "conformant". The ceiling now equals the
  recommendation.

  A `LocalVerificationPolicy` constructed with a leeway above 60 now throws
  `IllegalArgumentException` instead of being accepted. The default (60) is
  unchanged, so this affects only deployments that explicitly widened it.

### Fixed

- Clear the SecurityContext when a caller's token is rejected (#37)
- Lower the clock-skew ceiling 300s -> 60s (§13.4 observation 5) (#34)

## [1.0.0-alpha23] - 2026-08-02

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha21.

## [1.0.0-alpha21] - 2026-07-30

### Added

- Implement OIDC/SSO relying-party helpers (CONTRACT §12)

### Changed

- Re-sync vendored CONTRACT.md to contract 1.6
- Re-sync vendored CONTRACT.md to contract 1.5
- Bump the minor-patch group with 5 updates
- Bump actions/checkout from 7.0.0 to 7.0.1

### Fixed

- Stop runExclusive treating a settled refresh as busy
- Widen Sensitive.expose() to public (F-02, CONTRACT §7 rule 3)

## [1.0.0-alpha18] - 2026-07-24

### Changed

- Bump org.junit.jupiter:junit-jupiter (#21)
- Bump actions/setup-java from 5.5.0 to 5.6.0 (#20)
- Ratchet jacoco LINE floor 0.92->0.93 (#23)

## [1.0.0-alpha16] - 2026-07-22

### Added

- Implement getUserInfo/getUserInfoAsync (CONTRACT §1.1)

### Changed

- Vendor userinfo.proto + CONTRACT 1.3 (§1.1 gRPC userinfo)

## [1.0.0-alpha15] - 2026-07-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha12.

## [1.0.0-alpha12] - 2026-07-19

### Fixed

- Supply organization context for login/refresh (CONTRACT §5.1) (#19)

## [1.0.0-alpha11] - 2026-07-18

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha10.

## [1.0.0-alpha10] - 2026-07-18

### Added

- OIDC / SSO relying-party helpers (CONTRACT.md §12, adopting contract version
  1.4): the nine canonical operations — `oidcDiscover`, `oidcBegin`,
  `oidcExchange`, `oidcRefresh`, `loginClientCredentials`, `introspect`,
  `revoke`, `ssoStart`, `ssoComplete` — exposed directly on `AxiamClient`
  (new `io.axiam.sdk.oidc` package for the supporting types), each with a
  `*Async` `CompletableFuture` companion. Built entirely on existing SDK
  machinery: the §4 cookie jar, §6 TLS configuration, §7 `Sensitive` wrapper,
  §9 single-flight refresh guard (extended with `RefreshGuard.runExclusive`
  so `oidcRefresh` can never interleave with a cookie-session `refresh()`),
  and the §10 JWKS verifier (extended with `JwksVerifier.forJwksUri`/
  `verifyForOidc` to read `jwks_uri` from the discovery document and to raise
  a stable §12.3 reason code per failed rule). `oidcBegin` is pure local PKCE
  (`SecureRandom` + `MessageDigest`, S256-only) with no network I/O; every ID
  token is validated in full (algorithm, signature, issuer, audience, time,
  nonce — §12.4) before `oidcExchange`/`oidcRefresh` return, discarding the
  whole token set on any failure. New `OAuthProtocolError`, a sub-type of the
  now-non-`final` `AuthError` (existing `catch (AuthError e)` code keeps
  working), surfaces an `OAuth2ErrorResponse` body from `/oauth2/*`; a 401
  from `/oauth2/token`/`/oauth2/introspect`/`/oauth2/revoke` never enters the
  §9 refresh guard. `OidcStateStore` + the in-memory `MemoryOidcStateStore`
  (10-minute TTL, single-use `consume`) are optional, opt-in state storage for
  framework glue. New Spring MVC `AxiamOidcLoginRoutes` (a
  `RouterFunction<ServerResponse>` login-redirect + callback pair),
  auto-registered by `AxiamAutoConfiguration` only when the consuming
  application sets `axiam.oidc.enabled=true`. This SDK now conforms to
  CONTRACT.md §1–§12 (was §1–§11). No new runtime dependency.

- gRPC-only `getUserInfo` operation (CONTRACT.md §1.1, adopting contract version
  1.3): `GrpcAuthzClient.getUserInfo()` and its `CompletableFuture`-returning
  `getUserInfoAsync()` twin invoke `axiam.v1.UserInfoService/GetUserInfo` on the
  client's existing gRPC channel — the low-latency counterpart of the server's
  REST `GET /oauth2/userinfo`. The request is empty; identity is derived
  server-side from the bearer token. Returns a typed
  `GrpcAuthzClient.UserInfo { sub, tenantId, orgId, Optional<String> email,
  Optional<String> preferredUsername }` — `sub`/`tenantId`/`orgId` are always
  present, while `email` (`"email"` scope) and `preferredUsername` (`"profile"`
  scope) are populated only when the access token carries the gating scope.
  Calling it with no token raises `AuthError` client-side without a wire call;
  a gRPC `UNAUTHENTICATED` participates in the §9 single-flight refresh guard and
  retries the RPC once, reusing the same auth + `x-tenant-id` metadata and
  refresh-retry machinery as `checkAccess`. The vendored `proto/` and
  `CONTRACT.md` were re-synced to contract 1.3 (new
  `proto/axiam/v1/userinfo.proto`).

- Client-certificate / mutual-TLS (mTLS) support (CONTRACT.md §6.1):
  `AxiamClient.builder(...).clientCertificate(byte[] certPem, byte[] keyPem)`
  configures a client-side X.509 identity (PEM certificate chain + PKCS#8
  private key) that is applied to **both** the REST (OkHttp `KeyManager`) and
  gRPC (`GrpcSslContexts.keyManager`) transports. A new
  `GrpcAuthzClient(target, refreshGuard, session, customCaPem, clientCertPem, clientKeyPem)`
  constructor carries the same identity onto the gRPC channel. Presenting a
  client certificate never relaxes strict server verification; both cert and key
  are required together (else `IllegalArgumentException` at `build()`), a
  malformed PEM fails at construction time, and the private key is held as
  secret material (never exposed via a getter, `toString()`, or logs).

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha9.

### Fixed

- `Sensitive.expose()` widened from package-private to `public` (CONTRACT.md
  §7 rule 3, contract 1.5): CONTRACT.md §12 hands `accessToken`/
  `refreshToken`/`idToken` on `OidcTokenSet` to the calling application in the
  `/oauth2/token` response body, not via a `Set-Cookie` the SDK captures on
  the caller's behalf, so a §12 caller had no way to read the tokens it was
  handed — `expose()` was reachable only from within `io.axiam.sdk` itself.
  Additive and non-breaking: redaction (`toString()`, Jackson serialization)
  is unaffected, and there is still exactly one accessor and no implicit
  reachability path.
- REST HTTPS hostname verification: the OkHttp client no longer overrides the
  hostname verifier with `HttpsURLConnection.getDefaultHostnameVerifier()` (an
  always-reject verifier that failed verification for every host); it now uses
  OkHttp's built-in strict `OkHostnameVerifier` (full RFC 2818 SAN/CN matching).

## [1.0.0-alpha2] - 2026-07-16

### Added

- Declarative authorization helpers (CONTRACT.md §11): the framework-free
  `@AxiamRequireAuth`, `@AxiamRequireAccess`, and `@AxiamRequireRole`
  annotations (`io.axiam.sdk.annotations`) plus the Spring MVC
  `AxiamAuthorizationInterceptor` that enforces them, auto-registered by
  `AxiamAutoConfiguration` via a `WebMvcConfigurer`. Enforcement runs after the
  §10 authentication guard, issues the check for the authenticated end user
  (`subject_id`), resolves the resource UUID from a path variable or a static
  literal, and maps outcomes to 401/403/400/503 (fail closed on transport
  failure). The example Spring Boot app gains an annotated
  `GET /documents/{id}` controller.
- Subject-aware `AxiamClient.checkAccess(subjectId, action, resourceId, scope)`
  overload (and its `checkAccessAsync` twin) carrying `subject_id` in the
  request body; the existing overloads are unchanged.

### Changed

- This SDK now conforms to CONTRACT.md §1–§11 (was §1–§10).

## [1.0.0-alpha] - 2026-07-15

First alpha release of the official Java client SDK for AXIAM. This is an early,
pre-production preview published to Maven Central for evaluation and feedback —
the public API may still change before the beta and stable releases.

### Added

- REST client (OkHttp) covering the AXIAM API surface (authentication,
  authorization checks, tenant/user/role/resource management).
- gRPC client for low-latency authorization checks.
- Spring Boot integration for guarding application endpoints.
- `io.github.ilpanich:axiam-bom` Bill of Materials to keep SDK artifact
  versions aligned in consumer projects.
- Strict TLS by default with no certificate-verification bypass surface.
- Fully documented public API (Javadoc, published to javadoc.io).
- Spring Boot example application.

[1.0.0-alpha]: https://github.com/ilpanich/axiam-java-sdk/releases/tag/v1.0.0-alpha
