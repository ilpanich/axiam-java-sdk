# axiam-sdk (Java)

[![CI](https://github.com/ilpanich/axiam-java-sdk/actions/workflows/sdk-ci-java.yml/badge.svg?branch=main)](https://github.com/ilpanich/axiam-java-sdk/actions/workflows/sdk-ci-java.yml)
[![Coverage Status](https://coveralls.io/repos/github/ilpanich/axiam-java-sdk/badge.svg?branch=main)](https://coveralls.io/github/ilpanich/axiam-java-sdk?branch=main)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.ilpanich/axiam-sdk.svg)](https://central.sonatype.com/artifact/io.github.ilpanich/axiam-sdk)
[![javadoc](https://javadoc.io/badge2/io.github.ilpanich/axiam-sdk/javadoc.svg)](https://javadoc.io/doc/io.github.ilpanich/axiam-sdk)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Official Java client SDK for [AXIAM](https://github.com/ilpanich/axiam) — Access eXtended Identity and Authorization Management.

**Platform documentation:** <https://ilpanich.github.io/axiam/> — getting started, the authorization model, the OAuth2/OIDC surface, and the operations guides. This README covers the SDK; the site covers the server it talks to.

Source: [ilpanich/axiam-java-sdk](https://github.com/ilpanich/axiam-java-sdk)

## Package identity

- **Maven coordinates:** `io.github.ilpanich:axiam-sdk` (BOM: `io.github.ilpanich:axiam-bom`)
- **GroupId:** `io.github.ilpanich`
- **ArtifactId:** `axiam-sdk`
- **Registry:** Maven Central
- **API docs:** [javadoc.io](https://javadoc.io/doc/io.github.ilpanich/axiam-sdk) — served automatically from the `-javadoc.jar` on Maven Central
- **License:** Apache-2.0
- **Java:** 21 minimum (`SupportedVersions.MIN_JAVA_RELEASE`) — see [Supported Java versions](#supported-java-versions)

## Contract conformance

This SDK conforms to **contract 1.77** (§34.21): the management surface is 218 operations in 30
namespaces, and every case of `conformance-vectors.json` whose clause binds this SDK passes (two
groups do not bind it: `possession`, because no helper answers from a gRPC verdict, and
`mailed_links`, because it ships no link parser). `management_ids` (§27.4 rule 2) has nothing to
run: every UUID path parameter is a `java.util.UUID`, so no other value can be passed. What a 1.76 application must know is in
[Security rules of contract 1.77](#security-rules-of-contract-177).

Before that it conformed to **contract 1.76** (§34.20): the management surface was 216 operations in
30 namespaces, with the new `emailTemplates()` namespace and `privacy().getOidcConsentClient`;
those new operations need AXIAM **1.9.0 or later**. The optional members (`tokensValidAfter`,
`addressHistory`, `linkDeletionGraceDays`, the `algorithm` of a credential) are absent from an
older server's answers and decode as such, `addressHistory` as an empty list. It also conforms to
**contract 1.75** (see the changelog for what it adds: a logout succeeds only on
`204`, the webhook header rules, `clientIp` on a token exchange, `revokeRegistrationToken` and managed
provider links). This SDK conforms to **contract 1.74**: CONTRACT.md §1–§13 and §12.7, §14, §15, §17, §19,
§20, §21, §22, §23, §24, §25, §26, §27, §28, §28.12, §29, §30, §31, §32, §33, §34, §36 and §37, with
§32.7 and §33.2 signed — including §6.1 mTLS (client-certificate
authentication) and its §6.1 rules 6–10 `authenticateDevice()` login, the §1.1
gRPC-only `getUserInfo` operation and the §1.1.1 gRPC-only `validateToken`/
`introspectToken` pair, the §10.1 minimum local-verification set (with its rule 9
sender-constrained-token fix — see below), the §12 OIDC/SSO relying-party helpers,
the §13 webhook-signature verifier, the §20 UMA 2.0 Protection API and ticket grant,
the §21 FAPI 2.0 profile and mTLS client credentials (including §21.7 DPoP proof
verification), the §22 reactor runtime, the §23 OPAQUE (RFC 9807) login path, the
§24 WebAuthn relying-party layer with its §24.6a JSON bridge, the §25
account-lifecycle and MFA-enrolment operations, §26 Pushed Authorization Requests
(RFC 9126), the §27 Management API — all 218 operations across 30 namespaces (the
§36 `network` namespace included), with the §27.6 declarative layer, including the
§27.6.1 manifest additions (contract 1.51) and the §27.6.2 `network` manifest section — the §28 MCP resource-server helpers, the §28.12 RFC 7592 client
configuration operations, the §29 SAML service-provider (`saml`), §30 directory
(`directory`), §31 outbound SCIM target (`scimTargets`) and §32 SSF stream (`ssf`)
management namespaces with their call-site documentation, explicit-null and
no-secret-on-response rules, the §32.7 SSF receiver helper (`io.axiam.sdk.ssf`), and
the §33 CIBA client helpers (`cibaInitiate`, `cibaPoll`, `cibaAwait`,
`cibaHandlePing`) including the §33.2 signed request form for all three algorithms
(PS256, ES256, EdDSA). The §21.3.1 vector A amendment (the seventh
`mtls_endpoint_aliases` member, `backchannel_authentication_endpoint`) is pinned.
Nothing of §28.12–§33 is carved out, and those sections are met as the
clarifications of §34.2 read them (P1 – P12, as contract 1.60 amends them; the Java
follow-up F-59-04 is closed): `poll` never records a `jti` it does not return, a
replay store that cannot answer is a `NetworkError` and no verdict, the SSF key cache
expires within ten minutes and a failed key fetch counts toward the once-a-minute
limit, a `5xx` on `cibaPoll` is transient whatever its body, no write goes out twice —
not by OkHttp's connection-failure re-send, not by a refresh after a tenant-path
`401`, not by a redirect — and an unknown value is refused locally rather than sent.
Every §34.4 row contract 1.60 assigns to Java is done: the §27.15 members
(`window_minutes`, `allow_sha1_signatures`, `idp_metadata_signing_cert_pem`) and note
8's explicit-`null` clear on `federation.updateConfig`, §31's `expected_updated_at`
(sent as the caller's string, and carried by `ReplacementBodies.from`), the §19.1
`ssf_unjudged` event (`TelemetryEvent.SsfUnjudged`), and the §12.1 refresh `scope` and
§21.5 discovery checks. §35 (certificate revocation lists) is informative and has no
SDK surface. Contract 1.61 (additive) is met too: `Certificate.user_id` and its two request
members (§27.11 rule 5), `SsfStreamInput.expected_updated_at` with the three meanings of
`events_requested` on an update, which `ReplacementBodies.from(SsfStream)` honours (§32.2, §32.3
rule 4), and the rest of §34.5 is informative. `CibaPendingList` (§33.3 rule 16) is a console
surface no registry operation returns, so this SDK has no model for it.

`privacy().downloadExport(token)` and `tenants().exportAudit(tenantId)` return the export as `byte[]`,
exactly as received, held in memory (request a very large audit trail directly). It holds personal
data. The request timeout covers the transfer, so a large export can need a longer one. A download link works once and the call is never retried: if the answer is lost, request a new
export.

```java
byte[] export = client.privacy().downloadExport(token);        // the link works once: store it
Files.write(Path.of("my-data.json"), export);
byte[] trail = client.tenants().exportAudit(tenantId);
Files.write(Path.of("audit.ndjson"), trail);
```

Contract 1.62 (released as **1.1.0**, §34.6) is met too: the `network` namespace
(`client.management().network()`, twelve operations; `POST /api/v1/network/decide` is not
SDK work) and its place in the manifest (`ManagementManifest.Builder.networkPolicy`,
`networkSegment`, `networkProfile`; §27.6.2); `ConflictError.reasonCode()` (§36.4);
the change-taking stream form `ReplacementBodies.ssfStream(stream, changes)` (§32.2), with
`SsfStream.updatedAtRaw()` keeping the server's own `updated_at` string and the three
meanings of `events_requested` stated at `updateStream`; an assigned `null` is "none" and
the request `user_id` of `certificates.generate` and `signCsr` is a `String` (§27.11 rule
5); and the device grant authenticating its client (§14.1: a configured secret goes in the
form body at `deviceAuthorize` and every `devicePoll`, a public client sends none). This
SDK has no `private_key_jwt` assertion and generates no DPoP proof, so those two rows of
§14.6 do not apply to it. No session or adopted credential is ever attached to a request to
`/oauth2/*` (§12.1 rule 3, §6.1 rule 11, §14.6): only a credential the caller hands to one
call, such as the RFC 7592 `registration_access_token`, goes there. Manifest pruning: not
offered in any namespace (§27.10). Contract 1.63 (released as **1.1.1**) is met too: no `axiam_*` cookie and no `X-CSRF-Token` on any
`/oauth2/*` request (§6.1 rule 11, §12.1 rule 3, §14.6), `ScimTargetResponse.updatedAtRaw()` sent as
`expected_updated_at` (§31.3 rule 4), and the refusal of an unknown profile enumeration at `plan`
(§27.6.2 item 4). This SDK ships no helper that builds or signs an `AuditEventMessage` (it is a consumer
only), so the §8 local refusal of reserved actions does not apply; it generates no DPoP proof. **Contract 1.74 (§34.18, §38) is met:** the vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` are re-vendored (206 operations in 29 namespaces); `users.list_roles` answers `UserRoleAssignment` (`source`, `groupId`, `groupName`); `UpdateUserRequest.currentPassword`, `OidcAuthorizeRequest.currentPassword`, and the optional `currentPassword` of `users().deleteMfaMethod(...)`, `users().resetMfa(...)`, `mfaConfirm(...)` and `webauthnRegisterFinish(...)` are `Sensitive` and sent only when given (a request carrying one is never re-sent by the §9 guard); the lock-report operations and `users().inviteProviderLink(...)` are generated; and the §38 self-service link operations are on `AxiamClient` (`listMyProviderLinks`, `startProviderLink`, `completeProviderLink`, `unlinkProvider`, `linkProviderIdToken`, each with an `Async` twin; contract 1.75 adds more, see [Provider links, step-up and link offers](#provider-links-step-up-and-link-offers-38-contract-175)). They need a console sign-in (`login`): a token minted for an OAuth2 client, including every §37 native sign-in, is refused `403`; start and complete a link through the same `AxiamClient` (one cookie jar). **§38.6 row: Java | MUST — implemented | MAY — implemented | MUST — implemented.** **Contract 1.73 (§6.3, §34.17: TLS 1.3 minimum) is met:** every TLS connection the SDK builds — REST, the JWKS fetch, gRPC and the `ReactorConnections` AMQP factory, with or without a §6.1 client certificate — offers TLS 1.3 only, set per client and never through a JVM property, with no opt-out; see [TLS 1.3 minimum](#tls-13-minimum-63-contract-173). **Contract 1.71 (§34.15, ECDSA P-384 and P-521 keys) is met as well:** `KeyAlgorithm` carries `ECDSA_P384` (`"EcdsaP384"`) and `ECDSA_P521` (`"EcdsaP521"`) and decodes openly like `CertificateType` (§27.13 rule 2: an unrecognised value is `UNKNOWN`, never a failed response, and a request carrying `UNKNOWN` is refused locally before it is sent, §34.4 R-22); a P-384 or P-521 PKCS#8 key is a §6.1 client identity on every transport; a P-521 server chain is verified on REST, AMQP and the JWKS fetch but **not on gRPC** — see [mTLS / client certificates](#mtls--client-certificates) for both postures. `EcdsaP384` is the value for a `Server` certificate a browser will validate: browsers refuse an Ed25519 certificate and a P-521 TLS leaf. The vendored `CONTRACT.md` is contract **1.73**, which also carries contracts 1.70–1.72 (1.72: §12.8 binds the Go SDK's login glue; nothing for this SDK to change). **Contract 1.70 (§6.2, post-quantum key exchange) is met as well:** every TLS transport offers `X25519MLKEM768` first where its TLS stack can, keeps the classical groups as fallbacks, never requires the hybrid group, touches no process-global TLS state, and answers `postQuantumKexAvailable()`; see [Post-quantum key exchange](#post-quantum-key-exchange-62-contract-170) for the per-transport floors. The 1.69 text that follows is what the previous vendoring met: contract 1.69 (`ilpanich/axiam` commit `c4c4e44`) adds §34.13: the back-channel logout token carries its JWKS `kid` and `verify_logout_token` selects by it, the requester's unsigned-response opt-out is removed and its discard event is fixed, and the AMQP verification rules; contract 1.67/1.68 added the §8 signed authorization responses, §10.1 rules 10–12, §11.2 rule 11 and §12.8, all met here. `openapi.json` and `management-registry.json` are re-vendored from `ilpanich/axiam` commit `656b055` (contract 1.71: `KeyAlgorithm` gains two values and the spec digest changes; still 202 operations in 29 namespaces, none added); `proto/` is unchanged since `5f9d079` (contract 1.66, `openapi.json` 1.2.0). Contract 1.66 (§34.10) adds no operation: it binds a federated sign-in to the client that started it (§12.1 rule 12b) — `ssoStart`, `ssoStartOauth2` and the SAML login set the `__Host-axiam_fed_bind` cookie and the completions refuse with `401` without it, so an application must start and complete one sign-in through the same `AxiamClient` (one §4 cookie jar); the optional `reauthenticate` start input (rule 12c) is not exposed. Contract 1.65 adds the §37 native sign-in with a provider ID token (`loginWithProviderIdToken`, `AxiamClient.nativeNonce()` and `ProviderNonce`) and the optional `idp_hint` of `oidcBegin` and `oidcPar` (§12.1, §26.2 rule 8); the regenerated management members are `default_idp` on the OAuth2 client bodies, `refresh_reuse_response` on the settings bodies (with the new `OAuth2Policy` and `RefreshReuseResponse`), and `native_login` on the federation-config bodies; a replayed refresh token now ends the session server-side by default (§9), which §9's single-flight guard already keeps this SDK from causing. **Server floor:** federation-config admin calls (`federation.create_config`, `get_config`, `list_configs`, `update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**: `FederationConfigResponse.native_login` is required from 1.2.0, and a response from an older server fails to decode (a Jackson `MismatchedInputException`). `oidcPar` pushes the begin URL's `axiam_idp_hint` when its own `idpHint` is unset (the argument wins). The 1.64 text that follows is what the previous vendoring met:  Contract 1.64 (released as **1.1.2**) adds one rule, met here: a `429 rate_limit_exceeded` on a device-code poll is not terminal — `deviceLogin` waits `Retry-After` (a minimum, capped at the `expires_in` deadline), counts it as one interval, does not raise the interval for it, and polls again (§14.2 rule 9, §14.6). The status decides, not the body: any `429` is that wait, a `429 slow_down` included, and a `5xx` is a transport failure whatever its body (rule 6). The refusal at `plan` of an unknown profile enumeration now quotes the raw value the read carried (length-capped), as §27.6.2 item 4 asks of an SDK that keeps the value.

**Versioning.** From 1.0.0 this SDK is stable and follows [Semantic
Versioning](https://semver.org/): a breaking change to the public API ships only in a
new major version, with one reading of "breaking" that the contract makes explicit. **A
contract record may add a member or widen a type in a minor release** (a response gains a
field, a request gains an optional one, an enumeration gains a value), **and a removal
waits for 2.0.0.** Java records make that visible: the generated §27 models are
records, so a member the server's schema adds later adds a component to the canonical
constructor, and a type a contract record widens changes the component's type. Build
request bodies with their builders or factories where they have one, and treat
positional construction as tied to the contract version. Source-breaking changes are named
in the [CHANGELOG](CHANGELOG.md) when they ship; 1.1.0's are the `String` `userId` of
`CreateCertificateRequest` and `SignCertificateCsrRequest`, and `SsfStream`'s
`updatedAtRaw`; 1.1.1's (the CHANGELOG's 1.2.0 entry) is `ScimTargetResponse`'s `updatedAtRaw`
(§31.3 rule 4, contract 1.63). 1.1.2 has none.

§12.7, §14, §15, §17, §19, §20, §21, §22, §23, §24, §25, §26, §27, §28, §28.12, §29,
§30, §31, §32, §32.7, §33, §33.2 signed and §34 are named
rather than folded into the range because they landed after this SDK already
claimed §1–§13: widening the range silently would turn a statement that was true
when written into a different claim without anyone editing it.

§24.6b — the linked-API ceremony helper — is **deliberately absent**. The JVM has
no authenticator, and §24.6b rule 2 forbids emulating one in software: a
"credential" held in process memory is not a second factor. See
[WebAuthn / passkeys](#webauthn--passkeys-iaxiamsdkwebauthn-24) for what an
Android app does instead.

See [`CONTRACT.md`](CONTRACT.md) for the full cross-language behavioral contract.

### Contract 1.51 (dogfooding remediation)

| Item | Status |
|---|---|
| §5.2 rule 1 / §5.2.2 rule 4 — the acting tenant, `X-Axiam-Tenant` | **Shipped**, on every `/api/v1` POST this client sends for as long as an acting tenant is set on this handle — `management()`, `checkAccess`/`batchCheck`, `refresh()`, `logout()`, and the self-service and WebAuthn POSTs (MFA enroll/confirm/setup, resend-verification, password reset, WebAuthn register/authenticate/discoverable). `AxiamClient.Builder.withActingTenant(UUID)` at construction, `AxiamClient.actingTenant(UUID)`/`clearActingTenant()` on a built client — the header is unconditional on every such call while it is set (CONTRACT 1.52 N5.1, C-12), never conditioned on whether a login result is held; a held login's `organizationLevel`/`reachableTenantIds` instead gates, client-side with zero wire calls, whether `actingTenant(UUID)` itself refuses an out-of-scope switch. REST-only. §5.2.2 rule 4 forbids clearing or rewriting the header for self-service calls, so it is sent "as normal" there too, letting the server decide which tenant a call about the caller's own id belongs to. The one exception is `webauthnSetupRegisterStart`/`Finish`, which §24.1 forbids from carrying any of this client's session state at all |
| §6.1 rules 6–10 — `authenticateDevice()` | **Shipped**. `AxiamClient.authenticateDevice()`/`authenticateDeviceAsync()`; reachable only on a client built with `clientCertificate(...)` (zero wire calls otherwise); adopts the token, withholding any stale `axiam_access` cookie; never enters the §9 refresh guard for this credential's own 401s |
| §1.1.1/§10.3 — `validateToken`/`introspectToken` | **Shipped**. `GrpcAuthzClient.validateToken`/`introspectToken` (+ `Async` twins), sharing this client's existing gRPC channel and interceptor; `cnf` modelled as optional and distinct from a present-but-empty confirmation |
| §10.1 rule 9 fix | **Shipped — a real defect, fixed.** See the callout below |
| §27.6.1 — manifest `resources[].metadata` | **Shipped.** `ManagementManifest.Builder.metadata(resourceKey, JsonNode)`; drift is JSON value equality of the whole object |
| §27.6.1 — manifest two-shape role binding | **Shipped.** `ManagementManifest.RoleBinding.role(key)` / `.scoped(role, resource[, inherit])`; one role may be bound to a subject on several resources (contract 1.75), and the same subject, role and resource twice is refused before any request; an assignment of a named role on an unlisted scope is a `Remove`, made after the `Create`s; only a change of `inherit` on the same scope is unassign-then-assign, with the previous binding restored on a failed assign and both outcomes reported (`StepOutcome.restored()`, and the restore's own error in `restoreError()` when it failed too). If the process ends between the two calls, the subject holds neither until the next `apply`; losing a role with a `deny` grant widens access. AXIAM's own `404` on an unassign (`error` is `not_found`) means the assignment is already gone (AXIAM 1.8.0 or later answers it for a scope the subject does not hold the role on): `apply` counts it as removed and goes on, restoring nothing it did not remove; the response does not tell an unknown role or subject apart from that. Any other `404`, a gateway's for example, fails the step, and other errors are reported as before, and a direct `unassignFrom*` call still throws `NotFoundError`. Two resources of one name under one parent are refused An interrupt does not abort an unassign that has been sent: `apply` waits for its answer. It then restores the previous assignment only when the outcome of the unassign is unknown (no answer, `408` or a `5xx`); it does not stop the pair, but `close()`, `logout()` and a new sign-in do, so wait for `apply` to return before them. If `apply` reports that both the assign and the restore of a rebind failed, look at `plan` before applying again. One `plan` or `apply` of a client runs at a time: a second one waits (the wait can be interrupted), also when the first was only abandoned (`Future.get(timeout)`, a cancelled `CompletableFuture`). Another client or process is not held back. A binding that may be lost with nobody to receive the report is logged once, at `ERROR`, with the role, subject and resource ids |
| §27.6.1 item 5 — drift of a role grant's `effect` and scopes (contract 1.77) | **Shipped.** `plan` shows it as an update naming the difference; applied as revoke then grant; see [Security rules of contract 1.77](#security-rules-of-contract-177) |
| §27.6.1 — manifest `service_accounts` | **Shipped.** `ManagementManifest.Builder.serviceAccount(key, name, description)`; reconciled by name, which the server does not uniquely enforce — an ambiguous name fails `plan` before any write; the one-time `client_secret` is on `ApplyReport.createdServiceAccounts()`, survives a later action's failure, and `apply` never rotates it |

`logout()` ends only a session that this client's own sign-in created. After `authenticateDevice()`
it discards the device token, sends nothing and succeeds. An application that holds a refresh token
from CIBA or the device grant ends that grant with `revoke(...)`.

**Only a `204` of the logout is success.** An expired or refused access token is renewed once,
privately, and the logout is sent with the result. Every other answer throws, a refused refresh
(`401`) included: it does not prove that the session is over, and no logout is then sent. If a
refresh was already running and failed, the logout is still sent once with the access token held.
**After a failed `logout()` do not tell the person that they are signed out.** Say that the sign-out
could not be confirmed: the session may still be live at the server.

### §10.1 rule 9 — a real defect, fixed (contract 1.51, Breaking)

`JwksVerifier.verifyAccessToken` — the entry point `AxiamAuthenticationFilter` (this
SDK's default servlet-container guard) reaches for every request — used to return a
token's claims without checking `cnf` at all. §10.1 rule 9 requires a token carrying
`cnf` to be refused by any entry point with no evidence for it; a certificate-bound
token — exactly what §6.1's device login mints by default — was therefore accepted
as an ordinary bearer token by every route this SDK guards. A device token lifted off
a device, or replayed off the wire without the device's own connection, opened any
`AxiamAuthenticationFilter`-guarded route.

`verifyAccessToken` now refuses any token carrying `cnf` unconditionally (it has no
transport evidence to offer). `verifySenderConstrained(token, tenantId,
presentedThumbprint)` is unchanged in meaning and is the entry point with evidence;
`AxiamAuthenticationFilter` now calls it, reading the presented certificate from the
connection — the standard `jakarta.servlet.request.X509Certificate` request
attribute a servlet container populates for a TLS client-auth handshake — **never**
from a header, which would make the whole mechanism forgeable. A resource server
that previously accepted device tokens through the filter now answers `401` for one
unless the servlet container's connector is configured for client-certificate
authentication.

### Which sessions gate `actingTenant()` (§5.2 rule 1, contract 1.51)

`actingTenant(UUID)` refuses client-side only when this session **holds a login
result** — `organizationLevel`/`reachableTenantIds` from a response this client
actually parsed. What counts as one, verified against `openapi.json` and, for the
one case its schema under-documents, against the server's own handler:

| Call | Records real scope? | Why |
|---|---|---|
| `login`, `verifyMfa` | **Yes** | `LoginSuccessResponse` (has `user.organization_level`) |
| `mfaSetupConfirm`, `webauthnSetupRegisterFinish` | **Yes** | Also typed as `LoginSuccessResponse` in `openapi.json` — the same schema as `login` |
| `loginOpaque` (`/auth/opaque/login/finish`) | **Yes** | `openapi.json` omits a response schema for this route, but the server's handler (`opaque_login_finish`, `crates/axiam-api-rest/src/handlers/opaque.rs`) builds its success response through the **same** `cookie_response_from_output` helper `/auth/login` uses — verified against axiam's own source, not assumed. The field is genuinely on the wire even though the spec under-documents it |
| `webauthnAuthenticateFinish`, `webauthnDiscoverableFinish` | **No — reset to unknown** | `WebauthnLoginResponse` has no `user` field at all (`access_token`/`refresh_token`/`session_id`/`expires_in` only) — there is nothing to read |
| `ssoComplete`, `ssoCompleteOauth2`, `ssoCompleteHandoff` | **No — reset to unknown** | Explicit `session.resetPrincipalScope()` regardless of what the response carries — federation completion never reports `organization_level` today, and coupling this gate to a shape that could change under a different IdP integration is the wrong place to find that out |
| `authenticateDevice` | **No — reset to unknown** | `DeviceAuthResponse` has no `user` field; a device holds no login result by design (§6.1) |
| `refresh` | **No — reset to unknown** | This SDK's settled choice under CONTRACT 1.52 N5.5 (C-12), which leaves resetting on refresh as a conforming SHOULD-not: rather than let a stale scope answer for whatever `refresh()` renews, this SDK resets it, exactly as every other credential-changing call does |
| `logout` | **No — reset to unknown** | CONTRACT 1.52 N5.5 (C-12): a MUST |

**This is a deliberate divergence from axiam-rust-sdk**, which treats OPAQUE,
WebAuthn, SSO and MFA-setup completion uniformly as holding no login result — it
sends the header and lets the server's `403` answer for all four, rather than
reading response shapes case by case. Rust's choice is simpler and equally
conforming (CONTRACT.md leaves this open); this SDK reads real data where the wire
genuinely carries it (`mfaSetupConfirm`, `webauthnSetupRegisterFinish`,
`loginOpaque`) so `actingTenant()` can refuse an out-of-scope switch **before** a
wire call for those three paths too, and falls back to Rust's same "unknown, let
the server decide" answer exactly where the wire genuinely carries nothing
(`webauthnAuthenticateFinish`/`Discoverable`, SSO, device login). Every credential
change resets to unknown first (`onCredentialChange()`), so a stale scope from an
*earlier* session never survives into a new one — the risk CONTRACT.md's own C-12
discussion of this question warns about — regardless of which of the two policies
above then applies.

### Declines (§8 rule 5, contract 1.51)

- **`webhooks` in the manifest** (§27.6) — the contract names it without specifying a
  shape, and no consumer has asked for it, matching the Rust reference's own decline.

## Local token verification (§10.1)

`AxiamAuthenticationFilter` verifies the access token **locally**, so it applies
the complete CONTRACT.md §10.1 minimum local-verification set — reaching it
through `JwksVerifier.verifySenderConstrained(token, configuredTenantId,
presentedThumbprint)`, not the plain `verifyAccessToken` entry point, since rule 9
requires the filter to check the connection's own evidence (see the callout
above):

| # | Claim | What this SDK does |
|---|-------|--------------------|
| 1 | signature | `alg` pinned to `EdDSA`, read off the raw JOSE header **before** any JWS parsing or JWKS lookup, so `alg: none` and HS-family confusion are rejected without ever consulting a key |
| 2 | `exp` | **Required.** A token with no `exp` is a permanent credential and is rejected; a wrong-typed `exp` fails at claims-parse time |
| 3 | `nbf` | Honoured when present; absent is valid |
| 4 | `tenant_id` | **Required** and asserted against the configured tenant; a null/blank configured tenant fails closed |
| 5 | `iss` | Checked **only** when an expected issuer is configured (optional, unset by default — no issuer is ever assumed) |
| 6 | `aud` | **A decision every guard makes** (contract 1.75): name the expected audience(s), of which `aud` must contain one, or set `acceptAnyTenantAudience`. With neither, or both, the guard does not start. A user-facing resource server uses `JwksVerifier.RECOMMENDED_RESOURCE_SERVER_AUDIENCE` (`"axiam:user"`), one serving machines `axiam:m2m`; no audience is ever filled in |
| 7 | clock skew | `JwksVerifier.DEFAULT_CLOCK_SKEW_SECONDS` (60 s), bounded by `MAX_CLOCK_SKEW_SECONDS` (60 s) — an out-of-range value is refused, never silently applied |
| 9 | `cnf` | A token carrying `cnf` is refused unless the connection's own evidence (the presented client certificate) matches it; `verifyAccessToken` — the signature-only primitive, exempt by name and doc (CONTRACT 1.52 N1, C-12) — refuses any `cnf`-bound token unconditionally instead, having no evidence to check it against |
| 13 | `sub` | **Required**, a non-empty string |
| 14 | `permissions` | A token with a `permissions` member (an RPT) is refused unless `acceptPermissionTokens` is set, see below |

**The identity is the request's, never the session's.** The Spring filter sets it on a
`SecurityContext` of its own, restores the previous one after the request, saves nothing to the HTTP
session and verifies the token again on async and error dispatches. Send the token on every request.

These are configured through `JwksVerifier.LocalVerificationPolicy`, or via
Spring properties read by the auto-configuration:

```properties
axiam.base-url=https://axiam.example.com
# The tenant's UUID, not its slug: the guard compares it with the token's tenant_id claim.
axiam.tenant-id=00000000-0000-0000-0000-000000000000
# Required: the audience(s) your tokens carry, one value, a comma-separated value or a YAML list ...
axiam.expected-audience=axiam:user
# ... or, instead, accept any audience of the tenant. Exactly one of the two.
#axiam.accept-any-tenant-audience=true
# Only for a resource server that enforces RPT permissions (default false).
#axiam.accept-permission-tokens=true
# Optional.
axiam.expected-issuer=https://axiam.example.com
axiam.clock-skew-seconds=60
# Optional: PEM CA bundle trusted (in addition to the system roots) for the JWKS fetch and the default clients.
axiam.custom-ca-path=/etc/axiam/ca.pem
```

```java
JwksVerifier verifier = new JwksVerifier(
        baseUrl,
        new JwksVerifier.LocalVerificationPolicy(
                "https://axiam.example.com",                        // or null: no iss check
                JwksVerifier.RECOMMENDED_RESOURCE_SERVER_AUDIENCE,  // or .withExpectedAudiences(..)
                JwksVerifier.DEFAULT_CLOCK_SKEW_SECONDS));
// Alternatives: LocalVerificationPolicy.defaults().withAcceptAnyTenantAudience(),
// and, on a resource server that enforces RPT permissions, .withAcceptPermissionTokens().
```

`verifyAccessToken` and `verifySenderConstrained` with no audience decision throw a
`ValidationError` naming both options; an `AxiamClient` with no guard needs none.

**Permission tokens (RPTs, §10.1 rule 14, §11.2 rule 12).** An RPT carries only what a resource
owner or policy granted on particular resources, so a guard that does not read those permissions
must not take it for a sign-in: it is refused with `401` by default. With
`acceptPermissionTokens`, a well-formed one is admitted, `AxiamAuthentication.permissions()` lists
its unexpired entries (`null` for any other token), and it has **no authorities**:
`@AxiamRequireAuth` passes, `@AxiamRequireRole`, `@AxiamRequireScope` and `hasRole` do not, and
`@AxiamRequireAccess` passes only for a (resource, action) pair the RPT names, after which the
server still decides. A guard of your own that does not use `AxiamAuthorizationInterceptor` must
check `permissions()` itself.

`JwksVerifier.verifySignatureOnlyUnchecked(...)` is the raw signature-only
primitive §10.1 permits for integrators implementing their own policy. Its name
states the omission: it checks **no** claims at all, and the SDK's own guards
never call it.

### The session-revocation feed (§10.4, contract 1.44, opt-in)

§10.2 records the gap this narrows: local verification proves a token was issued
and has not expired, never that the session behind it still exists. A logout or a
role removal does not reach a token already in a caller's hands until it expires
— for the rest of its lifetime, which the organization sets. The documented answer has been "route the decision
through gRPC introspection instead", which is correct and costs a round trip
**per request**.

A deployment can publish `GET /oauth2/revocations`: the hashed ids of the
sessions revoked within the last access-token lifetime. Attach a poller and the
guard rejects a revoked session within **one poll interval** instead, for one
cacheable fetch per interval:

```java
RevocationFeed feed = new RevocationFeed(new OkHttpClient(), baseUrl);
JwksVerifier verifier = new JwksVerifier(
        baseUrl, JwksVerifier.LocalVerificationPolicy.defaults(), feed);
```

**It is not a control, and every property follows from that.** It is off unless
you pass one — the one- and two-argument constructors are unchanged and remain
the default everywhere. It is fetched in the background, one fetch at a time with
a 5 second timeout, and only the first is waited for: `verifyAccessToken` reads the
held set until the document's `ttl` runs out. A feed that is down is not retried on
every request, because the interval is measured from the last *attempt*. And it
**never fails closed**: an unreachable feed, a non-`200`, a body that does not
parse, or an `alg` this build does not know all behave exactly as no feed at all
— and specifically not as an empty list, which would assert that nothing has been
revoked and is a guard silently honouring no revocations while appearing to
honour them. All seven rules above run first and still decide; the feed can only
ever turn an accept into a reject, and the `AuthError` it throws names the
session rather than the credential — "the session is gone" is not "this token was
never valid".

A token with no `sid` — a client-credentials token, an RPT, a token exchange —
is never matched against it. There is no session behind one, and hashing `jti`
instead would match nothing while looking like it worked.

`DEFAULT_POLL_INTERVAL` is 30 seconds and `MIN_POLL_INTERVAL` clamps anything
shorter to 15; the cached set is bounded at `MAX_ENTRIES`, and a document larger
than the bound is treated as unusable rather than truncated — a truncated set is
a guard that admits some revoked sessions and reports none. A `RevocationFeed` is
thread-safe: share one across the guards that should poll once between them
rather than once each.

## Security rules of contract 1.77

- **`https` only (§6).** Every address the SDK is given or discovers must be `https`; `http` is
  accepted for a loopback host only, and there is no opt-out. A scheme-less gRPC target is opened
  with TLS. A discovery document is held to `oidcExpectedIssuer(...)` when you configure one.
- **A custom CA adds.** `customCa(...)` is trusted beside the system roots, on every transport.
- **A client you supply.** `Builder.httpClient(...)` has its TLS socket factory, trust manager and
  hostname verifier replaced; its interceptors, proxy and DNS resolver stay yours to answer for. A
  client you give to `new RevocationFeed(...)` is used as it is: you answer for host name
  verification and the TLS 1.3 floor there.
- **Type-level guards are inherited (§11.2 rule 14).** An `@AxiamRequire*` annotation on a base
  class, an interface or a composed annotation now guards the route.
- **A grant that changed (§27.6.1 item 5).** `apply` changes a grant whose `effect` or scopes differ
  from the manifest by revoking and then granting; between the two calls the role holds neither. If
  the grant fails, the report says the role holds neither, `apply` stops and the next run plans a
  `Create`. Losing a deny widens access. An empty scope list is the same as an omitted one.
- **Second factor (§5.2 rule 4, §38.1 rule 20).** A change of sign-in factors or provider links on
  an account that has a factor throws `SecondFactorRequired`; the sign-in stays. Repeat it with
  the password or step-up token **and** a `SecondFactorProof` (`totp`, or the answer to
  `webauthnStepUpStart`). A directory account sends its directory password for every factor,
  the first included.
- **Limits of a check (§11.2 rule 15).** `batchCheck` splits more than 100 checks into several
  requests, in order, and fails as a whole; an action or scope over 256 bytes is refused locally.
- **Introspection.** Apply `cnf` of an `IntrospectionResult` before you treat an `active` token as
  usable, and compare `aud`.
- **Mailed links.** A reset or verification link carries the token after `#`
  (`?tenant_id=…#token=…`). A page of your own reads the fragment first, then the query, and
  removes both from the address bar.
- **SSF receiver (§32.7).** The default replay store is in memory: it is forgotten on restart and
  not shared between instances, so a captured SET can be accepted once more. A receiver that acts
  on `session-revoked` or `credential-change` should use a `ReplayStore` that persists and is shared.

## Supported Java versions

| | Version | Why this one |
|---|---|---|
| **Floor** | 21 | LTS. `maven.compiler.release` in `pom.xml`, so it is the bytecode level written into every class file. Exported as `SupportedVersions.MIN_JAVA_RELEASE`. |
| **Newest LTS** | 25 | The current LTS (2025-09). Gated so the LTS most production images ship stays proven. |
| **Newest** | 27 | The newest GA feature release (2026-09). Exported as `SupportedVersions.NEWEST_TESTED_JAVA`. |

**The SDK is compiled against the floor, and run against the newest.** Those
are two different claims, and one JDK cannot make both — which is why the
gating matrix in `sdk-ci-java.yml` runs `mvn test` on **JDK 21, JDK 25 and
JDK 27**. `maven.compiler.release` stays at **21 on every leg**: the JDK 25 and
JDK 27 legs compile to Java 21 bytecode with the newer compiler and then *run*
it on that JDK's runtime. That is exactly the situation a consumer is in when a
jar built in CI lands on whatever JDK the production base image ships.

The bytecode level takes care of the lower bound by itself — a JVM older than
21 refuses to load the class files at all, with `UnsupportedClassVersionError`,
and nobody is left guessing. There is no equivalent for the upper bound:
release-21 class files load happily on any later JVM whether or not anyone ever
ran them there, and a removed internal, a changed default, or a strengthened
module boundary shows up only at execution. The JDK 25 and 27 legs are what
turn that into something proven rather than assumed.

Java 22, 23, 24 and 26 are superseded six-month feature releases and are not
gated; the SDK is expected to run on them, and `SupportedVersions` reports
honestly that they are untested. See
[`examples/version-compatibility`](./examples/version-compatibility) for a
runnable preflight.

`VersionPolicyTest` fails the build if `maven.compiler.release`, the CI matrix
and the two `SupportedVersions` constants ever stop agreeing.

## Getting started

### Maven

```xml
<dependency>
  <groupId>io.github.ilpanich</groupId>
  <artifactId>axiam-sdk</artifactId>
  <version>1.9.0</version>
</dependency>
```

Consumers depending on multiple AXIAM artifacts (e.g. `axiam-sdk` alongside a
future companion module) should import the BOM instead of pinning individual
versions:

```xml
<dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>io.github.ilpanich</groupId>
      <artifactId>axiam-bom</artifactId>
      <version>1.9.0</version>
      <type>pom</type>
      <scope>import</scope>
    </dependency>
  </dependencies>
</dependencyManagement>
```

### Gradle (Kotlin DSL)

```kotlin
dependencies {
    implementation("io.github.ilpanich:axiam-sdk:1.9.0")
}
```

Or via the BOM:

```kotlin
dependencies {
    implementation(platform("io.github.ilpanich:axiam-bom:1.9.0"))
    implementation("io.github.ilpanich:axiam-sdk")
}
```

### Quick start

`tenantId` is a **required, positional** argument to `AxiamClient.builder(...)`
— AXIAM is multi-tenant and there is no default tenant (CONTRACT.md §5); a
blank value throws `AuthError` at construction time. Because a tenant slug is
only unique *within* an organization, `login`/`refresh` additionally require
**organization context** (CONTRACT.md §5.1): supply it with `.orgSlug("acme")`
(or `.orgId(UUID)`) — omitting it makes `login` fail at runtime with
`400 "must provide org_id or org_slug"`. `AxiamClient` is `AutoCloseable`, so
always construct it with try-with-resources to release its underlying OkHttp
connection pool/dispatcher:

```java
try (AxiamClient client = AxiamClient.builder("https://axiam.example.com", "acme-tenant")
        .orgSlug("acme")
        .build()) {
    LoginResult result = client.login("user@example.com", "password");
    if (result.mfaRequired()) {
        result = client.verifyMfa(result.challengeToken(), "123456");
    }
    boolean allowed = client.can("read", "documents/123");
}
```

See [`examples/`](examples/) for runnable per-capability examples covering
login+MFA, REST authorization, gRPC `CheckAccess`, the AMQP consumer, passkeys,
account lifecycle, pushed authorization requests, the management API and its
declarative layer, end-to-end device mTLS provisioning, and a complete Spring
Boot 3.x application wiring `AxiamAuthenticationFilter` explicitly in a
`SecurityFilterChain` bean.

### mTLS / client certificates

For IoT devices and service accounts that authenticate by **mutual TLS**
(CONTRACT.md §6.1), configure a client-side X.509 identity — a PEM certificate
chain plus its PKCS#8 private key — via `clientCertificate(...)`. The same
identity is applied to **both** the REST and gRPC transports of the client, and
strict server verification is never relaxed (a client certificate is purely
additive; the system trust store, plus any `customCa(...)`, still validates the
server). The JWKS fetch behind local verification honours `customCa(...)` too,
and presents the client certificate only to a JWKS on the same origin as the
base URL, never to a `jwks_uri` on another host:

```java
byte[] certPem = Files.readAllBytes(Path.of("client-cert.pem")); // chain, leaf first
byte[] keyPem  = Files.readAllBytes(Path.of("client-key.pem"));  // PKCS#8 (-----BEGIN PRIVATE KEY-----)

try (AxiamClient client = AxiamClient.builder("https://axiam.example.com", "acme-tenant")
        .customCa(serverCaPem)                    // optional: extra trusted server CA
        .clientCertificate(certPem, keyPem)       // client identity for mTLS
        .build()) {
    client.authenticateDevice();              // signs the certificate in; checks need a session
    boolean allowed = client.can("read", "devices/123");
}

// The same identity applies to the gRPC transport:
try (GrpcAuthzClient grpc = new GrpcAuthzClient(
        "dns:///axiam.example.com:9443",
        client.refreshGuard(), client.session(),
        serverCaPem, certPem, keyPem)) {
    // ...
}
```

Both the certificate and the private key are required together — supplying only
one throws `IllegalArgumentException` at `build()`, and a malformed PEM surfaces
as a clear error at construction time. The private key is treated as secret
material (CONTRACT.md §7): it is consumed into an in-memory key store and never
exposed via a getter, `toString()`, or logs. mTLS is opt-in; omitting
`clientCertificate(...)` leaves the default bearer/cookie behavior unchanged.

**ECDSA P-384 and P-521 (contract 1.71, CONTRACT.md §34.15 (d) and (e)).** The key may be
RSA, EC or Ed25519. A PEM PKCS#8 **P-384** or **P-521** key, under a P-384 or P-521 CA, loads
and is presented on REST (JDK TLS), on gRPC (Netty with its bundled BoringSSL) and on the AMQP
connections (JDK TLS). Both curves are tested with a real mutual-TLS handshake on REST and
gRPC, and loaded on the AMQP path. Server certificates, trusted through `customCa(...)`:

| Server chain | REST, AMQP, JWKS fetch (JDK TLS) | gRPC (Netty / BoringSSL) |
|---|---|---|
| P-384 leaf under a P-384 CA | verified | verified |
| P-521 leaf under a P-521 CA | verified | **not verified — the handshake fails** |

The gRPC limitation is the TLS stack's, not a check of this SDK's: BoringSSL does not offer
`ecdsa_secp521r1_sha512` in its ClientHello, so a P-521 server has no signature scheme it can
use, and Netty exposes no setting to change BoringSSL's verification preferences. Give a gRPC
listener a P-384 (or RSA) certificate. A P-521 *client* key is unaffected: BoringSSL signs with
it when the server asks for that scheme, as AXIAM's listeners do. For a `Server` certificate a
browser will see, issue `EcdsaP384`: browsers validate P-384 and RSA chains, and refuse an
Ed25519 certificate and a P-521 TLS leaf.

#### RFC 8705 §5 `mtls_endpoint_aliases` (contract 1.40, CONTRACT.md §21.3 rule 2)

A TLS listener decides whether to ask for a client certificate during the
handshake, before it has seen a byte of HTTP, so "request one on
`/oauth2/token` but not on `/oauth2/authorize`" is not something a single
listener can do. A deployment that wants both runs two — and
`mtls_endpoint_aliases` in the discovery document is how the second one is
named.

Once a client is built with `clientCertificate(...)`, every request it makes
presents that certificate, so the §12 helpers **prefer the alias** over the
top-level entry of the same name wherever the document publishes one:

| Operation | Endpoint aliased |
|---|---|
| `oidcExchange`, `oidcRefresh`, `loginClientCredentials`, `devicePoll`, `tokenExchange`, `umaExchangeTicket` | `token_endpoint` |
| `introspect` | `introspection_endpoint` |
| `revoke` | `revocation_endpoint` |
| `deviceAuthorize` | `device_authorization_endpoint` |
| `oidcPar` | `pushed_authorization_request_endpoint` |

Three things this deliberately does **not** do:

- **A null `mtls_endpoint_aliases()` is not an error.** It means "this
  deployment terminates mutual TLS on the issuer's own host", so the
  conventional endpoints keep being used. A deployment running
  `client_auth = optional` on one listener serves both populations there and
  correctly publishes nothing. The same holds one level in: every component of
  `MtlsEndpointAliases` is `@Nullable`, and an endpoint the object does not
  name falls back rather than failing the document.
- **No alias is ever synthesised.** Only the six endpoints RFC 8705 §5 lists
  can be aliased — never `authorization_endpoint`, `end_session_endpoint` or
  `jwks_uri`. The first two are front-channel and the third is public key
  material; sending a browser to an mTLS host raises a native
  certificate-chooser dialog most users cannot answer.
- **`issuer()` does not move.** It is an identifier, not an endpoint. §12.4
  rule 3 still requires a token's `iss` to equal the document's `issuer()` by
  exact string comparison, including for a token minted at an alias endpoint —
  the expected issuer is never derived from the host that was called.

A client built without `clientCertificate(...)` keeps using the top-level
endpoints even when the document publishes aliases: the alias exists for the
handshake, and there is no handshake to make.

##### A malformed alias is refused, never fallen back from (contract 1.43)

An alias that is *present* and cannot carry a certificate throws `AuthError`
rather than reverting to the top-level endpoint. Falling back looks like the safe
answer and is the dangerous one: the caller asked to authenticate with a
certificate, the operator published something unusable, and sending the
certificate to the front-channel host authenticates nothing while appearing to
work.

Two defects, each a refusal on its own — **not an absolute URL**, and **a scheme
weaker than the top-level endpoint the alias replaces**. The second compares like
with like: an alias substitutes for exactly one endpoint, so `https` → `http` is
a downgrade, while `http` → `http` is a development deployment and is accepted.

It is an `AuthError`, not a `NetworkError`, and that is not cosmetic: §16.3
retries `NetworkError` and only `NetworkError`, so the other choice would have
attempted a permanent, deterministic misconfiguration three times and reported it
as transient.

The refusal is per endpoint, like the fallback itself: one malformed alias stops
the calls that would have used it and leaves every other endpoint working. And a
client built without `clientCertificate(...)` never reads the member at all, not
even to validate it, so a deployment whose aliases are malformed cannot break the
clients that never use them.

## Post-quantum key exchange (§6.2, contract 1.70)

A TLS session recorded today can be decrypted later by whoever breaks its key agreement. The
hybrid group `X25519MLKEM768` (ML-KEM-768 combined with X25519) keeps it secret unless both are
broken. AXIAM's listeners support the group, but its TLS library picks the first group **in the
client's order**, so a connection is post-quantum only if the client offers it first. This SDK
does, on every TLS transport, with or without a §6.1 client certificate, wherever the stack
underneath can:

| Transport | TLS stack | Offers `X25519MLKEM768` (first) from | Below that floor |
|---|---|---|---|
| REST (incl. the JWKS fetch) | OkHttp over the JDK's JSSE | **JDK 27**, and the **JDK 25** updates that carry the backport (25.0.5 verified); not JDK 21 or 26 | classical (X25519, P-256, ...), `rest` reports `false`, nothing fails |
| gRPC | Netty (`grpc-netty-shaded`) over its bundled **BoringSSL**, on any JDK 21+ | the SDK's floor: every platform Netty ships a native library for (Linux, macOS, Windows; x86-64 and ARM64) | Netty's JDK-provider fallback (no native library): follows the REST row; classical below it, `grpc` reports `false`, nothing fails |
| AMQP (`ReactorConnections`) | RabbitMQ client over the JDK's JSSE | same as REST | same as REST: classical, `amqp` reports `false` |

**How it is configured, and what is not touched.** On JSSE the SDK wraps the `SSLContext` it
builds for itself, and every socket and engine that context hands out gets
`SSLParameters.setNamedGroups(...)`: `X25519MLKEM768` first, then the runtime's own enabled
groups in their own order, so X25519, P-256 and P-384 remain offered as fallbacks. JDK 27 (and a
backported JDK 25) already orders the hybrid group first by default; the explicit setting keeps it
first on the SDK's connections either way. On BoringSSL, which supports the group but does not
offer it by default, the SDK sets `X25519MLKEM768:X25519:P-256:P-384` on the Netty `SslContext`
it builds for the channel. The SDK never sets `jdk.tls.namedGroups` or any other system or
security property, never calls `SSLContext.setDefault`, and never registers a provider; a test
asserts all of that is unchanged after handshakes. The hybrid group is never *required*: a server
that picks X25519 gets X25519.

**The two further hybrid groups (rule 7, contract 1.75).** `SecP256r1MLKEM768` and
`SecP384r1MLKEM1024` serve a peer limited to the NIST curves. Per transport:

| Transport | The two further groups |
|---|---|
| REST (incl. JWKS) and AMQP, JSSE | offered after `X25519MLKEM768`, ahead of the classical groups, wherever the JDK's provider lists them (JDK 27). Not on JDK 21, which lists none; verified there only that nothing changes |
| gRPC, BoringSSL | **declines**, because the BoringSSL in `grpc-netty-shaded` 1.86.0 refuses both names (`UNSUPPORTED_ELLIPTIC_CURVE`) |
| gRPC, JSSE fallback | as REST |

A list the SDK sets replaces the JVM's, so a deployment-wide `jdk.tls.namedGroups` does not remove
the hybrid groups from the SDK's connections. **`preferStrongestKex` is not offered** (rule 8):
the gRPC transport offers `X25519MLKEM768` and cannot order `SecP384r1MLKEM1024` first. None of
this is a FIPS claim.

**The capability query.** `AxiamClient.postQuantumKexAvailable()` returns a
`PostQuantumKexAvailability(rest, grpc, amqp)`; `GrpcAuthzClient.postQuantumKexAvailable()`,
`AuthClientInterceptor.postQuantumKexAvailable()` and `ReactorConnections.postQuantumKexAvailable()`
answer for one transport. Each is read from the stack actually in use (the JSSE provider's
supported groups, whether Netty's BoringSSL accepted the group list), never from a version table,
and does no network I/O. `true` means *offered*, not *negotiated*: a broker or proxy in front of
AXIAM negotiates what it supports.

**Caller-supplied objects are reported honestly.** A `Builder.httpClient(...)` override does not
change the REST answer, because its TLS socket factory is always replaced by the SDK's own (the
override's object itself is never modified). The AMQP answer describes the factories
`ReactorConnections` builds; a `Channel` or `ConnectionFactory` you build yourself and hand to
`AmqpConsumer` or `AuthzRequester` is yours, is not configured by the SDK, and is not described
by the query. A `GrpcAuthzClient` over a channel the SDK did not build reports `false`.

**The negotiated group (rule 5).** `GrpcAuthzClient.negotiatedKeyExchangeGroup()` returns the
group the most recent completed call negotiated (`"X25519MLKEM768"`, `"x25519"`, `"secp256r1"`,
...), read from BoringSSL. On Netty's JDK-provider fallback it returns `"unknown"`, because JSSE has
no public API for the negotiated named group. It is empty before the first completed call. REST and
AMQP run over JSSE, and this SDK has no accessor for them.

## TLS 1.3 minimum (§6.3, contract 1.73)

AXIAM requires TLS 1.3 for all external communication, and the SDK enforces the same floor on its
side: every TLS connection it builds offers **TLS 1.3 only**. A TLS 1.2 terminator between the SDK
and AXIAM (a load balancer, an ingress, an AMQP broker) is a handshake failure, surfaced as the
transport's usual `NetworkError` (or the gRPC/AMQP equivalent), never a silent downgrade.

| Transport | Where the floor is set |
|---|---|
| REST | the SDK's own `SSLContext`: every socket gets `SSLParameters.setProtocols({"TLSv1.3"})`; the OkHttp client's connection specs are TLS 1.3-only too, so a `Builder.httpClient(...)` override cannot bring TLS 1.2 back |
| JWKS fetch (local verification) | the fetch's own `java.net.http.HttpClient`, through `sslParameters(...)`, with or without a custom CA |
| gRPC | the Netty `SslContext` the SDK builds for the channel (`protocols("TLSv1.3")`), over BoringSSL and the JDK provider alike |
| AMQP (`ReactorConnections`) | the factory's own `SSLContext`, on the blocking (socket) and NIO (engine) paths |

The floor is set on the SDK's own contexts, clients and sockets only: no `jdk.tls.client.protocols`,
`jdk.tls.disabledAlgorithms` or other system or security property, and no `SSLContext.setDefault`.
There is no setting that lowers it. A `ConnectionFactory`, `Channel` or gRPC channel you build
yourself and hand to the SDK (`AmqpConsumer`, `AuthzRequester`, a caller-built channel) is
yours: its floor is enforced by you, not by the SDK.

## gRPC transport (`GrpcAuthzClient`)

For low-latency service-mesh authorization the SDK ships a gRPC transport,
`io.axiam.sdk.grpc.GrpcAuthzClient`, built from the same `AxiamClient`'s shared
refresh guard and session (one guard, never a second — CONTRACT.md §9). It wraps
a single long-lived, strict-TLS channel and injects the `authorization` bearer
token and `x-tenant-id` metadata on every call (§5). Each operation exposes a
blocking method plus a `CompletableFuture`-returning `*Async` twin (§1 Java async
convention). On gRPC `UNAUTHENTICATED` it drives the shared single-flight refresh
once and retries the RPC once (§9); errors map through the §2 taxonomy
(`PERMISSION_DENIED` → `AuthzError`, `UNAVAILABLE`/`DEADLINE_EXCEEDED`/… →
`NetworkError`).

```java
try (GrpcAuthzClient grpc = new GrpcAuthzClient(
        "dns:///axiam.example.com:9443",
        client.refreshGuard(), client.session(), null)) {

    // Single / batch access checks (CONTRACT.md §1)
    GrpcAuthzClient.AccessResult r = grpc.checkAccess("read", "documents/123");
    boolean allowed = r.allowed();

    // userinfo — gRPC-only (CONTRACT.md §1.1), the low-latency counterpart of
    // the server's REST GET /oauth2/userinfo. Empty request; identity comes from
    // the bearer token. Requires a prior login() — calling it with no token
    // raises AuthError client-side (no wire call).
    GrpcAuthzClient.UserInfo info = grpc.getUserInfo();
    String sub = info.sub();               // always present
    String tenantId = info.tenantId();     // always present
    String orgId = info.orgId();           // always present
    Optional<String> email = info.email();                       // only with the "email" scope
    Optional<String> username = info.preferredUsername();        // only with the "profile" scope

    // async twin
    CompletableFuture<GrpcAuthzClient.UserInfo> future = grpc.getUserInfoAsync();
}
```

## Declarative authorization helpers

On top of the §10 authentication guard (`AxiamAuthenticationFilter`), the SDK
provides the CONTRACT.md §11 declarative, per-endpoint authorization
annotations. Place them directly on a `@Controller` method (or type) to require
a specific AXIAM permission without writing `checkAccess(...)` in the handler
body:

```java
@RestController
public class DocumentController {

    // Requires the authenticated caller to pass a "read" access check on the
    // resource whose UUID is the {id} path variable.
    @AxiamRequireAccess(action = "read", resourceParam = "id")
    @GetMapping("/documents/{id}")
    public String read(@PathVariable("id") String id) {
        return "document " + id;
    }
}
```

Four annotations live in the framework-free `io.axiam.sdk.annotations`
package:

These annotations judge the identity `AxiamAuthenticationFilter` verified, and no other: a user
signed in by the application's own login is answered `401`. Put the filter in front of every
route that carries one.

| Annotation | Effect |
|------------|--------|
| `@AxiamRequireAuth` | Requires an authenticated identity (401 otherwise). |
| `@AxiamRequireAccess(action, resourceParam / resourceId, scope)` | Requires the authenticated caller to pass an AXIAM authorization check for `action` on the resolved resource. |
| `@AxiamRequireRole({"admin", ...})` | Local check that the verified token's **`roles` claim** contains at least one of the named roles (no server round-trip; 403 otherwise, and 403 when the token has no `roles` claim). Coarser than `@AxiamRequireAccess`; not a substitute for it. |
| `@AxiamRequireScope({"reports:read", ...})` | Local check that the verified token's **`scope` claim** contains at least one of the named scopes (403 otherwise). Added in 1.4.0. |

**`@AxiamRequireRole` reads `roles` and nothing else (1.4.0; breaking).**
Through 1.3.x the authentication filter turned every OAuth2 *scope* into a
Spring authority and `@AxiamRequireRole("admin")` matched an authority named
`admin` or `ROLE_admin`, so a user whose token carried the scope `admin` passed
the role guard whether or not they held the role, and a real admin whose token
lacked that scope was refused (N15). A scope is chosen by the *client* and
bounded only by its registration; it says nothing about what the user holds.
Now:

- `AxiamAuthenticationFilter` publishes each entry of the token's `roles` claim
  as `ROLE_<name>` and each entry of `scope` as `SCOPE_<scope>`. A scope named
  `ROLE_admin` becomes `SCOPE_ROLE_admin` and can never satisfy
  `hasRole("admin")`. The identity is an `AxiamAuthentication`, whose `roles()`
  is `null` when the token has no usable `roles` claim and an empty list when
  the claim is `[]`.
- A token with **no** `roles` claim, or one that is not an array of strings,
  fails every `@AxiamRequireRole` with **403**. Matching is exact and
  case-sensitive.
- **Your application must request the `roles` scope** for the guard to work:
  add `roles` to the scope you pass to the login (`axiam.oidc.scope`,
  `oidcBegin`, device, CIBA or client-credentials requests), and have an
  administrator add `roles` to the client's registered scopes. The SDK never
  adds it for you. Without it every `@AxiamRequireRole` answers 403.
- The `roles` claim lists the subject's **global** role names in the token's
  tenant as of the moment the token was minted, so it can lag by up to one
  access-token lifetime (15 minutes by default). `@AxiamRequireAccess` evaluates
  the engine live and remains the authoritative check.
- If you used `hasAuthority("users:read")`-style rules on the old verbatim scope
  authorities, change them to `hasAuthority("SCOPE_users:read")` or use
  `@AxiamRequireScope("users:read")`.

**The guard refuses tokens that are not access tokens (1.4.0).** AXIAM signs its
MFA-challenge, MFA-setup and WebAuthn-state tokens with the same key as access
tokens. `JwksVerifier.verifyAccessToken` / `verifySenderConstrained` (and so
`AxiamAuthenticationFilter`) now refuse, per CONTRACT §10.1 rules 10–12: a token
whose JOSE `typ` is present and is not `at+jwt` (ASCII case ignored, with or
without the `application/` prefix; a header with no `typ` is not refused by this
rule); a token whose claims contain a `purpose` member; and a token with no
`kid`, which is no longer matched to "the only key in the JWKS". An unknown
`kid` causes at most one JWKS refetch per 60 seconds per verifier. **A guard
fed access tokens minted by a server older than AXIAM 1.67 refuses them**
(they carry `typ: JWT`); the holders refresh.

Enforcement is by `io.axiam.sdk.spring.AxiamAuthorizationInterceptor`, a Spring
MVC `HandlerInterceptor` auto-registered by `AxiamAutoConfiguration` (via a
`WebMvcConfigurer`) whenever an `AxiamClient` bean and Spring MVC are present.
It runs strictly **after** authentication, reads the authenticated principal
from `SecurityContextHolder`, and issues the check for that end user (passing
`subject_id = <authenticated user id>`, not the application's own service-account
session). Method-level annotations override type-level ones.

Error mapping (standard `{ "error", "message" }` JSON body): unauthenticated →
**401** `authentication_failed`; denied → **403** `authorization_denied`;
missing/non-UUID resource → **400** `invalid_request`; authz transport failure →
**503** `authz_unavailable` (**fail closed** — a transport failure denies,
never allows). Decisions are never cached. `AxiamClient` also exposes a
subject-aware `checkAccess(subjectId, action, resourceId, scope)` overload that
the interceptor uses; the existing overloads are unchanged.

The annotated controller is demonstrated in
[`examples/spring-boot-app`](examples/spring-boot-app).

## OIDC / SSO relying-party helpers (`io.axiam.sdk.oidc`)

CONTRACT.md §12 adds thirteen operations for offering "Login with AXIAM"
(authorization-code + PKCE against AXIAM's own OIDC provider), service-account
`client_credentials` login, token introspection/revocation, and driving the
server's upstream-IdP federation endpoints. They are exposed directly on the
existing `AxiamClient` — there is no separate OIDC client type — and are built
entirely on the SDK's existing machinery (the §4 cookie jar, §6/§6.1 TLS
configuration, §7 `Sensitive` wrapper, §9 single-flight refresh guard, and the
JWKS verifier the §10 middleware uses).

| Operation | Wire call |
|-----------|-----------|
| `oidcDiscover()` | `GET /.well-known/openid-configuration`, cached per origin (&ge;5 min TTL), single-flight |
| `oidcBegin(configuration, redirectUri, scope, extraParams)` | none — pure local PKCE/state/nonce computation |
| `oidcExchange(configuration, code, codeVerifier, redirectUri, nonce, tenantId)` | `POST /oauth2/token` (`grant_type=authorization_code`) |
| `oidcRefresh(refreshToken, scope, tenantId, configuration)` | `POST /oauth2/token` (`grant_type=refresh_token`) |
| `loginClientCredentials(scope, tenantId, configuration)` | `POST /oauth2/token` (`grant_type=client_credentials`) |
| `introspect(token, tokenTypeHint, tenantId, configuration)` | `POST /oauth2/introspect` (confidential clients only) |
| `revoke(token, tokenTypeHint, tenantId, configuration)` | `POST /oauth2/revoke` (public and confidential clients; idempotent) |
| `ssoStart(federationConfigId, redirectUri, tenantId, tenantSlug, orgId, orgSlug)` | `POST /api/v1/auth/federation/oidc/start` |
| `ssoComplete(state, code)` | `POST /api/v1/auth/federation/oidc/callback` (session via `Set-Cookie`) |
| `ssoProviders(orgId, orgSlug, tenantId, tenantSlug)` | `GET /api/v1/auth/federation/providers` — identifiers in the **query string**, not a body. An **empty list is a success** |
| `ssoStartOauth2(federationConfigId, redirectUri, tenantId, tenantSlug, orgId, orgSlug)` | `POST /api/v1/auth/federation/oauth2/start` — a **plain-OAuth2** upstream (GitHub, Facebook, `generic_oauth2`); PKCE is mandatory and **server-side** |
| `ssoCompleteOauth2(state, code)` | `POST /api/v1/auth/federation/oauth2/callback` (session via `Set-Cookie`) |
| `ssoCompleteHandoff(code)` | `POST /api/v1/auth/federation/handoff` — redeems the single-use `axiam_handoff` code the SAML and Apple flows deliver. Valid 60 s, redeemable **once**; a `401` is terminal and is **never retried** |

#### Tenant-scoped endpoints, and two new members (contract 1.42)

Since contract 1.42 the discovery document may publish the tenant **inside** the
endpoints it advertises: the token, revocation, introspection,
device-authorization, PAR and end-session entries come back carrying
`?tenant_id=<uuid>` whenever the discovery request named a tenant or the
deployment sets `oauth2_default_tenant_id`. (`userinfo_endpoint` and `jwks_uri`
are never scoped.) The §12 helpers **replace** that parameter with the tenant
they resolve rather than appending a second one, while keeping every other query
parameter the endpoint carried — so the wire always shows exactly one
`tenant_id`, and it is the tenant the caller or the live session actually
authenticated against.

`OidcConfiguration` also gains two components, `code_challenge_methods_supported`
and `token_endpoint_auth_signing_alg_values_supported` (RFC 8414). Both are
`@Nullable` even though `openapi.json` marks them required, and deliberately so:
RFC 8414 defines no default for either, so an absent
`code_challenge_methods_supported` does **not** mean `S256`, and this model must
keep parsing a document from a non-AXIAM OP that predates them (§12.3 rule 6).
`null` means "the OP published nothing", which an empty list would erase. Both
are informational — the SDK's own PKCE method stays pinned to `S256`.

A constructor at the pre-1.42 arity is kept for source compatibility, defaulting
both to `null`, so existing `new OidcConfiguration(...)` call sites still
compile.

#### The four public login-provider operations, and their rules (contract 1.38)

**An empty provider list is a success** (§12.1 note 9). An unknown organization, a
known one with nothing configured, and a request naming no workspace at all *all*
answer `200` with an empty array. `ssoProviders` returns every one of them as an
ordinary result and never synthesises a not-found: the endpoint is deliberately
shaped so it cannot be used to enumerate organization or tenant slugs, and telling
the three apart client-side would rebuild that oracle. For the same reason
`ssoProviders` is the one federation operation that does **not** throw
client-side when no workspace resolves — it sends the request. You learn you named
the workspace wrongly at the start operations, where every failure is a uniform
`401`.

**`protocol` selects which start operation to call** (§12.1 note 10) — never
`providerKind`, which is branding:

| `provider.protocol()` | call |
|---|---|
| `FederationProvider.PROTOCOL_OIDC_CONNECT` | `ssoStart` |
| `FederationProvider.PROTOCOL_OAUTH2` | `ssoStartOauth2` |
| `FederationProvider.PROTOCOL_SAML` | the SAML login endpoint — not a §12 vocabulary operation |

The server refuses a mismatch with `400` rather than accepting it silently, so a
client that assumes OIDC fails on every GitHub button. An `OAuth2` provider also
issues **no ID token**: the server authenticates by calling a configured userinfo
endpoint, so there is no signature, no `nonce` and no `aud`. A UI rendering these
buttons should make that distinction visible rather than presenting the two as
equivalent.

**`FederationProvider` is modelled faithfully** — `id`, `providerKind`,
`displayName`, `protocol`, `hasBundledMark`, `inherited`, and the nullable
`buttonIcon` (a `data:` URL, absent for most providers). Inheritance from the
organization is resolved **server-side** (§12.1 note 13): pass back the workspace
and the `id` `ssoProviders` gave you, and compute nothing locally. `inherited` is
reported so an admin surface can show that a provider is not the tenant's to edit.

**A `400` from a start call is a configuration refusal** (§12.1 rule 12a). On the
SAML and Apple flows the identity provider never validates the SPA `redirectUri`,
so the server confines it to its own issuer origin plus
`AXIAM__AUTH__SSO_SPA_ORIGINS`. That refusal surfaces as **`NetworkError`** — §2's
`400` row, the taxonomy's configuration/programming-error member, as distinct from
the `AuthError` a `401` gets — and is not retried, because the same origin will be
refused again. Never build a `redirectUri` out of anything the identity provider
supplied.

```java
FederationProviderList list = client.ssoProviders();
// An empty list is normal: render a password form, not an error.
for (FederationProvider provider : list.providers()) {
    switch (provider.protocol()) {
        case FederationProvider.PROTOCOL_OIDC_CONNECT ->
                client.ssoStart(provider.id(), redirectUri);
        case FederationProvider.PROTOCOL_OAUTH2 ->
                client.ssoStartOauth2(provider.id(), redirectUri);
        default -> { /* Saml: use the SAML login endpoint */ }
    }
}

// SAML / Apple come back through a handoff code on your own callback route.
String code = request.getParameter(FederationProviderList.HANDOFF_QUERY_PARAM);
SsoCompleteResult session = client.ssoCompleteHandoff(code); // once, never retried
```

Each also has a `*Async` `CompletableFuture` companion (`oidcExchangeAsync`, …)
per CONTRACT.md §12.2's Java note, and a bare-`String` convenience overload
wherever the canonical signature takes a `Sensitive` secret.

```java
AxiamClient client = AxiamClient.builder(baseUrl, tenantId)
        .oidcClientId("my-app")
        .oidcClientSecret(clientSecret) // omit for a public client
        .build();

OidcConfiguration config = client.oidcDiscover();
AuthorizationRequest request = client.oidcBegin(config, redirectUri, "openid profile", null);
// redirect the browser to request.url(), persisting state/nonce/codeVerifier yourself

// ...on the callback, after checking the returned state matches...
OidcTokenSet tokens = client.oidcExchange(
        config, code, request.codeVerifier(), redirectUri, request.nonce());
System.out.println(tokens.idClaims().sub()); // validated ID-token subject
```

**The caller owns the login state.** `oidcBegin` and `oidcExchange` are
stateless by contract (CONTRACT.md §12.3 rule 1): the SDK never stores
`state`, `nonce`, or `code_verifier` anywhere. Persist the three values
returned by `oidcBegin` in your own HTTP session and pass `nonce`/
`codeVerifier` back into `oidcExchange` yourself. For a two-request
redirect flow, `io.axiam.sdk.oidc.OidcStateStore` (with the in-memory
`MemoryOidcStateStore` reference implementation — 10-minute TTL, single-use
`consume`) bridges the login and callback requests; a multi-instance
deployment should implement `OidcStateStore` against shared storage (Redis,
a database) instead.

Every ID token is validated in full (issuer, audience, expiry, signature,
nonce — CONTRACT.md §12.4) before `oidcExchange`/`oidcRefresh` ever return an
`OidcTokenSet`; any failure raises `AuthError` with a stable reason code
(`invalid_alg`, `unknown_kid`, `invalid_signature`, `invalid_issuer`,
`invalid_audience`, `token_expired`, `nonce_mismatch`) and discards the whole
token set — there is no partial success and no way to disable validation.
`access_token`, `refresh_token`, `id_token`, `client_secret`, and
`code_verifier` are always `Sensitive`-wrapped; `state` and `nonce` are plain
strings (not secrets). An `OAuth2ErrorResponse` body from `/oauth2/*` surfaces
as `OAuthProtocolError`, a sub-type of `AuthError` — existing
`catch (AuthError e)` code keeps working unchanged.

### Choosing the provider — `idp_hint` (§12.1, §26.2 rule 8)

```java
// Sends the browser straight to the provider instead of the chooser: axiam_idp_hint=corp-okta, once.
AuthorizationRequest request = client.oidcBegin(config, redirectUri, "openid", null, "corp-okta");

// Under PAR the hint rides the pushed body, never the redirect URL.
PushedAuthorizationRequest pushed = client.oidcPar(config, request, redirectUri, "openid", null, null, "corp-okta");
```

The value is a provider UUID, a `provider_slug` or a branded kind name (`google`, `github`, `facebook`,
`apple`, `microsoft`). The SDK refuses an empty value and one over 256 UTF-8 bytes and validates nothing
else; the server ignores a hint it cannot resolve. There is no `kc_idp_hint`.

### Spring MVC login routes (`io.axiam.sdk.spring.AxiamOidcLoginRoutes`)

A ready-made login-redirect + callback `RouterFunction<ServerResponse>` pair
for Spring MVC:

```java
RouterFunction<ServerResponse> oidcRoutes = AxiamOidcLoginRoutes.routes(
        client, new MemoryOidcStateStore(),
        new AxiamOidcLoginRoutes.Options("/oidc/login", "/oidc/callback", redirectUri));
```

Auto-registered by `AxiamAutoConfiguration` **only when the consuming
application opts in** with `axiam.oidc.enabled=true` (unlike the §11
authorization interceptor, this is never wired up by the mere presence of a
dependency — an OIDC login route is too large a behavioral surface to add
silently). Additional properties: `axiam.oidc.client-id` (required),
`axiam.oidc.client-secret` (confidential clients only), `axiam.oidc.redirect-uri`
(required), `axiam.oidc.login-path`/`axiam.oidc.callback-path` (default
`/oidc/login`/`/oidc/callback`), `axiam.oidc.scope`, `axiam.oidc.success-redirect`,
`axiam.oidc.tenant-id`.

**The tenant of the code exchange (§12.8 rule 5).** The exchange carries a tenant UUID:
`axiam.oidc.tenant-id` (`Options.withTenantId`), else the client's tenant when it was built with a
UUID, else the one an earlier login on that client resolved. With a tenant slug and none of the
others, both routes answer `500 configuration_error` and nobody is sent to sign in.

**The callback is bound to the browser that started the login (1.4.0;
CONTRACT §12.8, C7).** The login route sets a fresh 32-byte random value as the
`__Host-axiam_oidc_bind` cookie (`HttpOnly; Secure; SameSite=Lax; Path=/`, no
`Domain`, `Max-Age=600`) and stores its SHA-256 on the state entry
(`OidcStateEntry.bindingDigest()`). The callback consumes the entry first and
then compares the presented cookie in constant time; a missing cookie, an entry
with no digest, or a different value is the same `401 authentication_failed`
("unknown, expired, or already-used login state") as an unknown state, with **no
code exchange and no success hook**. Every callback response clears the cookie.
On an `http:` `redirect_uri` for `localhost`, `127.0.0.1` or `[::1]` — and only
there — the cookie is named `axiam_oidc_bind` and carries no `Secure`; on plain
HTTP to any other host the browser drops the `__Host-` cookie and every callback
fails closed. Two logins started at once in one browser share the cookie, so the
earlier callback is refused and the user starts again.

- **Custom `OidcStateStore`:** it must persist and return
  `OidcStateEntry.bindingDigest()` unchanged. A store that rebuilds entries from
  a fixed column list and drops it refuses every sign-in. Sign-ins in flight
  across the upgrade fail once and restart.
- **`returnTo`:** the login route reads an optional `returnTo` query parameter;
  the callback follows it only when it is a same-origin relative path (a single
  leading `/`, no `//` or `/\` prefix, no backslash, no control character). It is
  checked when stored and again before redirecting; a failing value is dropped
  and the glue falls back to `successRedirect` or the JSON summary. An absolute
  URL is never followed. `Options.withAllowReturnTo(predicate)` may widen the
  rule (for example an allowlist of your other origins); it is consulted only for
  values the default rule refuses, and a predicate that throws accepts nothing.
- **Creating your session:** `Options.withSuccessHandler((tokens, entry, request) -> ...)`
  receives the callback's `ServerRequest` (the request that completed the
  sign-in) beside the token set and the consumed entry, so you no longer need
  `RequestContextHolder`. The existing `Consumer<OidcTokenSet>` hook still works
  and runs first.

## UMA 2.0 — protecting resources whose owner isn't the caller (§20)

For a resource server holding data that belongs to *users*: instead of
answering an unauthorized request with a bare 403, tell the caller where to go
and get authority.

Registration and the ticket grant live on `AxiamClient`
(`umaRegisterResource` / `umaReadResource` / `umaUpdateResource` /
`umaDeleteResource` / `umaListResources`, `umaRequestTicket`,
`umaExchangeTicket`). Every Protection API call takes the **PAT** as an
explicit first argument — a client-credentials token carrying `uma_protection`
(§20.2 rule 1) rather than the client's ambient session, because that session is
usually a *user* session and a minted ticket binds to a `client_id`.

The registered id **is** the AXIAM resource id, so UMA scopes are AXIAM
actions: the same grants — deny rules included — govern an RPT-carrying request
and an ordinary one.

**Emitting the challenge.** Hand a `UmaChallenger` to the §11 interceptor and a
denial carries the ticket with it:

```java
UmaChallenger challenger = new UmaChallenger(
        "invoices", client.oidcDiscover().issuer(), pat, client);
registry.addInterceptor(new AxiamAuthorizationInterceptor(client, challenger));
// A denied @AxiamRequireAccess handler now answers 403 with
//   WWW-Authenticate: UMA realm="invoices", as_uri="…", ticket="…"
```

In a Spring Boot application the auto-configuration already registers an
interceptor without a challenger. Declare yours as a `WebMvcConfigurer` bean named
`axiamAuthorizationWebMvcConfigurer` so that it replaces that one; registering it
beside it checks every request twice, and in one order the 403 carries no ticket.
The client given to the interceptor must be signed in as a principal allowed
`authz:check_as` (a service account; an OAuth2 client's token is not admitted).

Opt-in, deliberately: minting on every denial by default would put a Protection
API call — and a live credential — behind every unauthorized request. And a
minting failure still denies plainly, never a 500 and never an allow.

**Consuming it.** `UmaChallenge.parse(header)` parses and *stops there*. It does
not exchange the ticket, because the `as_uri` it names was chosen by the server
that just refused you; auto-redeeming would send the requesting party's token
wherever a 403 pointed. The trust decision is the caller's:

```java
UmaChallenge challenge = UmaChallenge.parse(response.header("WWW-Authenticate"));
if (challenge != null && trustworthy(challenge.asUri())) {
    RequestingPartyToken rpt =
            client.umaExchangeTicket(challenge.ticket(), userToken, null, null);
}
```

`umaExchangeTicket` sends **one** request and never retries — the documented
exception to the §16 retry policy, because a ticket is consumed before the
request is evaluated, so a retry cannot succeed and under concurrency is exactly
the double redemption to avoid. On failure, obtain a *new* ticket.

Both halves run in [`examples/uma-resource-server`](examples/uma-resource-server)
and [`examples/uma-client`](examples/uma-client).

## Native sign-in with a provider ID token (§37)

A mobile or desktop app that uses Google, Apple or Facebook's *native* SDK holds an ID token the
provider signed for that app. `loginWithProviderIdToken` presents it to AXIAM's token endpoint
(`grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`) and returns the client's ordinary
`OidcTokenSet`. It is not a token exchange (§15) and never falls back to one.

```java
// A public client (the normal registration of an app) sends client_id and nothing else.
AxiamClient client = AxiamClient.builder("https://axiam.example.com", "33333333-3333-3333-3333-333333333333")
        .oidcClientId("my-mobile-app")
        .build();

// 1. A fresh pair per attempt. Give the provider's SDK `hashed`; keep `raw` for step 2 only.
ProviderNonce nonce = AxiamClient.nativeNonce();          // raw is Sensitive; hashed is lower-case hex
String providerIdToken = googleSignIn(nonce.hashed());    // the provider's own SDK, not ours

// 2. Send AXIAM the RAW nonce (never the hash). `provider` is a UUID or provider_slug, sent verbatim.
OidcTokenSet tokens = client.loginWithProviderIdToken(
        "corp-google", Sensitive.of(providerIdToken), nonce.raw(),
        List.of("openid", "profile"), null, null, null);   // scopes: none are added for you
```

What to know:

- **Never retried.** The provider's token is single-use across the deployment. Every refusal of it is
  the one generic `invalid_grant` (not refined, not retried); recover with a *fresh* provider token
  and a *fresh* nonce. A transport failure after the request left is a `NetworkError` and
  indeterminate. `consent_required` has spent the token as well.
- **No scopes means no `openid`** and so no ID token in the response; pass `openid` for `idClaims`,
  validated under §12.4 against the raw nonce.
- **Secrets.** Neither the provider ID token nor the raw nonce is logged, stored or placed in an
  error; hold the raw nonce for the length of the attempt only. The result is returned, not adopted as
  the client's credential (as `loginClientCredentials`); refresh it with `oidcRefresh`.
- `loginWithProviderIdTokenAsync` is the `CompletableFuture` twin.

## Device authorization grant (§14)

RFC 8628 — signing in a device that cannot show a browser: a TV, a CLI, a headless
commissioning tool.

```java
OidcTokenSet tokens = client.deviceLogin(null, null, null, authorization -> {
    // Called BEFORE the first poll. Display it however the device can —
    // screen, QR code, e-ink panel. The SDK never prints it for you.
    System.out.printf("visit %s and enter %s%n",
            authorization.verificationUri(), authorization.userCode());
});
```

`deviceAuthorize` and `devicePoll` are also public, for an application driving its
own loop. The polling rules are where implementations go wrong:

- **`slow_down` raises the interval permanently.** An SDK that backs off for one
  round and returns to the original interval will be told to slow down again,
  forever.
- **`access_denied` and `expired_token` stay distinct.** A human said no, versus
  nobody answered — the only information the device can act on.
- **Polling stops at `expiresIn`**, even if the server has not yet said
  `expired_token`.
- **A `5xx` mid-poll is not terminal.** A server restart must not lose a grant the
  user has already approved.

`deviceCode()` is `Sensitive`; `userCode()` deliberately is not — it exists to be
read aloud, and wrapping it would defeat the one thing it is for.
**The client authenticates (contract 1.62, §14.1).** A client built with
`oidcClientSecret(...)` sends it as `client_secret` in the **form body** at
`deviceAuthorize` **and** at every `devicePoll` — never as `Authorization: Basic`, even
for a client registered `client_secret_basic` — and a client built with a
`clientCertificate(...)` presents it on the connection. A public client (the usual
device) configures neither, sends `client_id` and no credential, and is not refused. The
poll names its `client_id` on every poll. A `401` `invalid_client` from either endpoint
is an `OAuthProtocolError`, never retried; a client registered for DPoP, which this SDK
cannot prove, meets it on the first poll. An interrupt during the inter-poll sleep restores the thread's
interrupt flag rather than swallowing it, so a shutting-down device can observe it.

A device or CIBA poll belongs to the session in effect when it started (or to none): a sign-in,
`logout()` or `close()` on the same client abandons it with `AuthError`.

Per §14.3 rule 4, `deviceLogin` **returns** the token set; this SDK does not adopt
it, matching its `loginClientCredentials` posture.

## Token exchange (§15)

RFC 8693 — a service holding a user's token exchanging it for a *narrower* one
before calling the next service.

```java
ExchangedToken exchanged = client.tokenExchange(
        Sensitive.of(userToken),
        OidcOperations.ACCESS_TOKEN_TYPE,   // required (§15.1), no default
        null, List.of("orders:read"),
        "orders-service", null, null, null);
```

For a **delegation**, pass an `actorToken`. It must have been issued to *this same
client* (§15.2 rule 9): the usual actor is the exchanging client's own
`client_credentials` token, so obtain it with the same client's `client_credentials`
grant and pass it yourself:

```java
// The actor is this client's own client_credentials token (§15.2 rule 9).
Sensitive actor = client.loginClientCredentials().accessToken();
ExchangedToken delegated = client.tokenExchange(
        Sensitive.of(userToken),
        OidcOperations.ACCESS_TOKEN_TYPE,
        actor,                           // issued to the exchanging client, not to another
        List.of("orders:read"), "orders-service", null, null, null);
// delegated carries act.sub == this client's client_id
```

An actor token issued to another client, a console sign-in or a service account is
answered `400 invalid_request` (`actor_token was not issued to the exchanging client`).
That surfaces as an `OAuthProtocolError`, unchanged: it is not retried, not rewritten
into an impersonation, and not repaired by substituting a token of the SDK's own.

Most of what this method does is refuse to be helpful:

- **No default `actorToken`.** Passing `null` asks for *impersonation*; the SDK
  will not quietly substitute the client's own session token and turn that into a
  delegation.
- **No auto-narrowing after `invalid_scope`.** The server refuses rather than
  silently narrowing precisely so the caller finds out here.
- **No refresh token, ever** — `ExchangedToken` has no such component. Re-run the
  exchange.
- **No adoption.** A MUST NOT, where `loginClientCredentials` adoption is a MAY.

**`clientIp` is your statement, not evidence** (§15.2 rule 11). The nine-argument `tokenExchange`
takes the end user's address as your backend saw it (one IPv4 or IPv6 address, no port, no list) and
sends it as `axiam_client_ip`; `null` sends nothing. The server records it as `client_ip_unverified`
and decides nothing from it. The SDK sends it as given, never fills it from a request header and does
not log it. A server older than AXIAM 1.8.0 ignores it.

### External-IdP subject tokens (§15.7)

The same method exchanges a token minted by a **trusted external IdP** — a
partner's Entra, Okta or Keycloak — for an AXIAM token scoped to what the
resolved AXIAM user may actually do. There is no separate operation, just an
overload that lets you name what kind of token you hold:

```java
ExchangedToken exchanged = client.tokenExchange(
        Sensitive.of(partnerToken),
        OidcOperations.JWT_TOKEN_TYPE,   // required; named, never guessed
        null,                            // no actor token, ever, here
        List.of("read:orders"), "https://orders.internal", null, null, null);
```

- **`subjectTokenType` is yours to state, and is required** (§15.1). The SDK
  never decodes the subject token to pick it, and never overrides what you
  named. There is no default: `null` or blank is refused client-side with no
  wire call, because a default would be the SDK choosing for you.
- **No actor token.** Delegation across a trust boundary is unsupported in v1;
  sending one is `invalid_request`, which the SDK will not work around by
  dropping it and re-sending.
- **One refusal is distinguishable.** `invalid_grant` whose `errorDescription()`
  is `the subject token's issuer is not configured for token exchange` means
  *fix the AXIAM trust configuration*. Every other `invalid_grant` means *fix
  your token*, and is deliberately generic.
- **Forward the result as-is.** It carries an `ext_exchange` claim naming the
  partner issuer; never strip it, and never read it as an authorization input.
  It also cannot be exchanged again — exchanges do not compose.

The operator guide is `docs/api/federated-token-exchange.md`.

## Logout — RP-initiated and back-channel (§12.7)

`logoutUrl` builds the redirect; `verifyLogoutToken` validates a token the OP
**pushed** to your back-channel endpoint.

```java
// The URL embeds the ID token: redirect to it, and do not log it.
String url = client.logoutUrl(Sensitive.of(storedIdToken));

// …and at your registered backchannel_logout_uri:
VerifiedLogoutToken verified = client.verifyLogoutToken(logoutToken, null);
if (verified.sid() != null) {
    endSession(verified.sid());   // that session ONLY
}
```

Without a valid `id_token_hint` for the browser's current session, AXIAM (1.9.0) asks the person
"Do you want to sign out?". They may stay signed in, so your `post_logout_redirect_uri` is not
certain to be called.

The verifier is where the security weight sits — the input arrives unsolicited and
instructs you to terminate a session. It checks the signature (same JWKS path and
same EdDSA/`kid` discipline as §12.4), `iss`, `aud`, that `events` carries the
back-channel-logout key (**the only thing separating a logout token from an ID
token**), that `nonce` is *absent* (its presence is how an ID token gets replayed
as one), that something is named, and freshness.

It returns `sid`/`sub`/`jti` rather than a bare `boolean`: you have to know *which*
session to end. **Dedup on `jti` yourself** — delivery is at-least-once, so a valid
token legitimately arrives twice; the SDK has no durable store and an in-memory
guard would silently drop a real second logout after a restart.

The time checks allow the leeway set with `Builder.oidcClockSkew`, resolved as for
ID tokens: 60 seconds when unset, never more than 60 seconds, and 0 for a negative
value.

## Decision reason codes (§11 rule 9)

`AccessResult.reasonCode()` — on both the REST and gRPC results — distinguishes
`no_grant` ("ask an admin for access") from `denied_by_rule` ("an admin has already
decided"). Opposite instructions to the person on the other end, which is why the
contract forbids collapsing them into a bare `false`. An unrecognised code is
surfaced verbatim and never changes `allowed()`; `null` means the server did not
send one.

## MCP resource-server helpers (`io.axiam.sdk.mcp`, §28, opt-in)

The resource-server half of the Model Context Protocol authorization
handshake: publish the RFC 9728 protected-resource metadata document that
tells an MCP client which authorization server guards this resource, and
answer its first, credential-less request with a `WWW-Authenticate` challenge
that names the document. AXIAM is the authorization server and implements
none of this — an MCP server built with this SDK is the resource server, and
`io.axiam.sdk.mcp` is the whole of its side. Nothing here performs network
I/O: the document and the challenge are pure local computation, and neither
is ever consulted when deciding whether a request is authorized — that stays
§10.1's and §11's decision, unchanged.

**Off by default, and additive when off.** With no `resourceMetadataUrl`
configured, every guard in this SDK behaves byte-for-byte as it always has —
no header, no status change, no exempted path.

```java
import io.axiam.sdk.mcp.Mcp;
import io.axiam.sdk.mcp.ProtectedResourceMetadata;

ProtectedResourceMetadata metadata = Mcp.protectedResourceMetadata(
        "https://mcp.example.com/mcp",
        List.of("https://axiam.example.com"),
        List.of("mcp:read", "mcp:tools"));

metadata.metadataPath(); // "/.well-known/oauth-protected-resource/mcp"
metadata.metadataUrl();  // "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
```

Validation happens at construction and it refuses rather than repairs — a
`resource` with a query or fragment, an `http` scheme off loopback, a
duplicate authorization server or scope, all raise `ValidationError`
(CONTRACT.md §2's existing taxonomy; §28 adds no new type) before any route
exists.

**Wiring it into Spring Boot** touches three collaborators, all built on the
same `resourceMetadataUrl`:

```java
JwksVerifier verifier = new JwksVerifier(baseUrl,
        new JwksVerifier.LocalVerificationPolicy(null, metadata.document().resource(), 60));

AxiamAuthenticationFilter filter =
        new AxiamAuthenticationFilter(verifier, tenantId, metadata.metadataUrl());

http.exceptionHandling(handling -> handling.authenticationEntryPoint(
                new AxiamMcpAuthenticationEntryPoint(verifier, metadata.metadataUrl())))
    .addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class);

registry.addInterceptor(new AxiamAuthorizationInterceptor(
        client, null, metadata.metadataUrl(), metadata.document().resource()));
```

- **`AxiamAuthenticationFilter`** reuses `JwksVerifier`'s own configured
  audience as the §28.5 rule 2 expected audience — §28 adds no second
  audience option — and refuses at construction if `resourceMetadataUrl` is
  given without one. Its own 401 (a credential was presented and rejected)
  gains the challenge directly.
- **`AxiamMcpAuthenticationEntryPoint`** is the other half of that same 401
  family: the *no credential at all* case. Spring's filter model means this
  one is not the authentication filter's own response to make — the filter
  passes an uncredentialed request through unchanged, since it might yet
  reach a route that permits anonymous access, and only Spring Security's own
  access-control layer knows whether the final answer is a 401 or a 200.
  Pairing this entry point (via `exceptionHandling().authenticationEntryPoint(...)`)
  with the same verifier and URL is what answers that 401 with the challenge.
  This split is this port's one structural divergence from the reference
  TypeScript implementation, where a single middleware function owns both
  branches — there is no Express-style "one function decides the whole
  response" seam in the servlet filter model to hang it on instead.
- **`AxiamAuthorizationInterceptor`**'s own 401 (no verified identity) and its
  403 `insufficient_scope` (a `@AxiamRequireAccess(scope = "…")` denial whose
  `reason_code` is `no_grant`) both gain the challenge; a `denied_by_rule`
  denial, a role failure, and a CSRF refusal never do. Where the same
  interceptor also carries a `UmaChallenger` (§20.3), a successfully minted
  UMA ticket wins — the §28 hint is used only when no `UmaChallenger` is
  configured or minting failed.
- **`AxiamProtectedResourceMetadataController`** is the `@RestController`
  serving the document itself, registered at its own derived path (never
  chosen) programmatically — a `@GetMapping` path must be a compile-time
  constant, and this one is only known once `metadata` is built. Answers
  `200`, unauthenticated, identical for every caller, with
  `Cache-Control: public, max-age=3600` and
  `Access-Control-Allow-Origin: *`. `AxiamAuthenticationFilter` exempts this
  exact path from its otherwise-global authentication check.

**Naming an inbound gRPC or AMQP guard is not part of this port.**
CONTRACT.md §28.5 rule 8 makes attaching the same challenge as
`www-authenticate` gRPC trailer metadata optional (MAY) for an SDK whose
guard also covers gRPC — and this SDK's `io.axiam.sdk.grpc` package is
entirely the *client* role (calling AXIAM's own `TokenService`/`AuthzService`
over gRPC), never a resource-server-side interceptor guarding inbound gRPC
calls to an application built with this SDK; there is no such guard here to
attach it to. §28.5 rule 8 forbids an AMQP equivalent outright ("there is no
client waiting on a response to re-authorize with"), so `io.axiam.sdk.amqp`
is untouched by design either way.

## Webhook signature verification (`io.axiam.sdk.webhook`, §13)

AXIAM signs every delivery:
`X-Axiam-Signature: t=<unix_seconds>,v1=<hex>,v2=<hex>`, where
`v1 = HMAC-SHA256(secret, "<t>.<raw_body>")` and
`v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n<X-Axiam-Event>\n<raw_body>")`.
`v2` covers the delivery id and the event type; `v1` covers neither. After a secret change the server
signs with the new and the previous secret until the grace window ends.

Pass the `X-Axiam-Delivery` and `X-Axiam-Event` headers. When your server is AXIAM 1.8.0 or later,
switch on `requireV2(true)`: without it, somebody who captured a delivery can strip the new signature
and replay the body for up to five minutes under another delivery id.

```java
import io.axiam.sdk.Sensitive;
import io.axiam.sdk.webhook.AxiamWebhooks;
import io.axiam.sdk.webhook.SignatureVersion;
import io.axiam.sdk.webhook.WebhookEvent;
import io.axiam.sdk.webhook.WebhookVerificationException;
import io.axiam.sdk.webhook.WebhookVerifyOptions;

// request.getBody() MUST be the exact raw bytes received off the wire —
// never re-serialize a parsed JSON body, since that changes key
// order/whitespace and breaks the MAC.
byte[] body = readRawBody(request);

try {
    WebhookEvent event = AxiamWebhooks.verify(
            Sensitive.of(webhookSecret),
            request.getHeader("X-Axiam-Signature"),
            body,
            WebhookVerifyOptions.builder()
                    .deliveryId(request.getHeader("X-Axiam-Delivery"))
                    .eventType(request.getHeader("X-Axiam-Event"))
                    .requireV2(true) // AXIAM 1.9.0 or later
                    .build());

    // Deduplicate on (this webhook, deliveryId), from a v2 result only.
    String key = event.signatureVersion() == SignatureVersion.V2
            ? "orders-webhook:" + event.deliveryId()
            : null;
    if (key == null) {
        handle(event);
        response.setStatus(200);
    } else if (seen.claim(key, Duration.ofSeconds(30))) { // atomic set-if-absent, short lease
        try {
            handle(event); // throws on failure, so the delivery is retried
            seen.extend(key, Duration.ofHours(24));
            response.setStatus(200);
        } catch (RuntimeException e) {
            seen.release(key); // the retry must be able to claim it
            throw e;
        }
    } else {
        // Done: 2xx, without doing the work again. Still in progress: 503, so the server retries.
        response.setStatus(seen.isDone(key) ? 200 : 503);
    }
} catch (WebhookVerificationException e) {
    // e.reason() is a stable Reason code; e.getMessage() never contains the
    // expected/received signature or the secret.
    response.setStatus(401);
}
```

**Deduplication.** The SDK ships no store; `seen` above is yours (for example Redis `SET NX PX`).
The key is the webhook plus `deliveryId()`, only from a result verified with `v2`. A key that is
**done** is answered `2xx` without doing the work again. One that is **in progress** is answered
`503`, so the server tries again. A **new** one is claimed atomically with a short lease, then the
work is done, then the key is marked done and kept at least as long as the webhook retries and never
under 24 hours; release it when the work fails. A `2xx` for a delivery still in progress loses the
event if that work fails. The server retries at most `retry_policy.max_retries` times (5 by default,
possibly 0), so the lease must be shorter than the retry time that remains. Never key on the
signature, `t` or the body. With a `v1` result there is no safe key (`deliveryId()` is `null`).
Give each webhook its own secret.

**Event type after `v1`.** `type()` is then the string member `event` of the signed body, and
AXIAM's user events have no such member, so expect `null`. Do not read the `X-Axiam-Event` header in
its place: `v1` does not sign it, and somebody who captured a delivery could change it (for example
`user.created` to `user.deleted`). Upgrade the server to AXIAM 1.8.0 first; then `v2` signs the type.

`AxiamWebhooks.verify` defaults to a ±300-second freshness window
(`AxiamWebhooks.DEFAULT_TOLERANCE`) and throws `WebhookVerificationException` on any failure. The
overloads without `WebhookVerifyOptions` check `v1` only. An empty secret is refused before any MAC,
as `SIGNATURE_MISMATCH` with a message saying the secret is empty (§13.3 rule 8).

## AMQP (§8) — a broker confirm is not evidence that AXIAM saw a message

This SDK is an AMQP SDK: `io.axiam.sdk.amqp` verifies the HMAC of the AMQP messages it
consumes (§8) and `io.axiam.sdk.reactor` serves hook events over the bus. Read
this before you build on a publisher confirm.

**A broker confirm is not evidence that AXIAM saw a message.** A publisher confirm (the
broker's `basic.ack` of a publish) means only that the *broker* accepted the message; it
never means AXIAM decided an authorization request or recorded an audit event. A server
running the **minimal profile** (`AXIAM__AMQP__ENABLED=false`) reads no AMQP queue at all:
it does not consume `axiam.authz.request` or `axiam.audit.events`, whatever a broker holds,
and a message sent there is confirmed by the broker and never read. This SDK never treats a
confirm as evidence that AXIAM saw a message. Against a minimal-profile server use REST or
gRPC; `GET /health` reports `profile: minimal` and lists `amqp_authz` and
`amqp_audit_ingestion` under `unavailable`.

**The consumer's handler receives the verified bytes (1.4.0; C2).**
`AmqpConsumer.consume` passes the handler the *canonical bytes the HMAC covered*
— compact JSON in wire order with `hmac_signature` removed — rather than the
delivery body. A body with a repeated key at any depth, or with content after the
JSON object, is nacked without requeue: such a body can verify while a different
reader of the received bytes sees a value the signature never covered. A handler
that parsed the body as JSON needs no change; one that read `hmac_signature` from
the bytes, or compared the bytes to the delivery, no longer finds it.

**Layout check (§8 rule 2c).** After the signature is cut, the canonical bytes' top-level member
names must be exactly an `AuthzRequest`'s or an `AuditEventMessage`'s declared members in declaration
order (optional members present in place or absent, nothing else). A tenant-signed `AuthzResponse`, a
cache-invalidation message or a reordered body is nacked without requeue and never reaches the handler.
There is no lenient mode for an unsigned message.

**Keys and redeliveries (§8, contract 1.75).** An empty signing key is refused with a
`ValidationError`, by `AmqpConsumer.consume` before it subscribes, by `ReactorServeOptions` at
`build()`, and by `Hmac.verify`, `ReactorProtocol.verifyEvent` and `ReactorProtocol.signedReply`.
When the handler throws anything but `ErrDrop` the consumer releases the message's nonce
(`NonceStore.release`) and requeues it, so the redelivery reaches the handler again; make the
handler idempotent. A message that was acked, dropped or refused stays spent.

**Typed consume and the discard event (1.4.0; contract 1.69, D-8, D-9, D-10).** A consumer is configured with
the *one* signed type it consumes and its own tenant:
`AmqpConsumer.consume(channel, queue, EventType.AUTHZ_REQUEST, tenantId, signingKey, handler, logger)`. The
layout check is against that type's members only, so a genuine, correctly signed `AuditEventMessage` delivered
to an `AUTHZ_REQUEST` consumer (and the reverse) is refused as `malformed` before the HMAC is computed. An
application that consumes both types runs two consumers. **Source-incompatible change to a released API** (the untyped `consume` overloads shipped in 1.3.0 and 1.3.1;
contract 1.69, D-9 forces it): `consume` gained the `EventType` and `tenantId` parameters. Migration: add
`EventType.AUTHZ_REQUEST` (or `AUDIT_EVENT`) and your tenant id after `queue`. Every discard logs exactly one
warning-level event with `timestamp`, `exchange`, `routing_key`, `tenant_id` (the consumer's own, never read
from the body) and `reason`, one of `malformed`, `unsigned`, `signature`, `key_version`, `stale`, `replay`,
chosen in the order of §8 rule 4; it never carries a signature, a nonce, a key or any part of the body. A body
that starts with anything but `{`, a UTF-8 byte-order mark included, is `malformed` (never stripped), and no
body can make either consumer throw or stop.

A correctly signed message whose `tenant_id` is not the consumer's `tenantId`, compared as UUIDs, is discarded
as `malformed` (contract 1.76): the handler never runs and its nonce is not spent. Every holder of the tenant's
subkey can sign, so the signature alone does not show which tenant a message is for. `consume` refuses a
`tenantId` that is not a UUID with `ValidationError`.

### Asking for an authorization decision over AMQP (`io.axiam.sdk.amqp.AuthzRequester`, 1.4.0)

`AuthzRequester` publishes a signed `AuthzRequest` on `axiam.authz.request` and
accepts only the server's signed answer to *that* request (CONTRACT §8 "Signed
authorization responses"):

```java
try (AuthzRequester requester = AuthzRequester.create(channel, tenantId, tenantSubkey)) {
    AuthzRequester.Decision d = requester.check(subjectId, "documents:read", resourceId, null);
    if (d.allowed()) { /* ... */ }
}
```

`tenantSubkey` is the tenant's AMQP subkey for `key_version` 2 (from the AXIAM
management API, never hardcoded). The request names a private reply queue (an
exclusive, auto-delete, broker-named `amq.gen-…` queue) in `reply_to`, with a
fresh unpredictable `correlation_id` and `nonce`; a reply queue that is empty or
starts with `axiam.` is refused. A response is a decision only when it parses
strictly (a JSON-boolean `allowed`; `tenant_id`, `nonce` and `hmac_signature`
present; no repeated or case-variant keys; the signature the trailing member),
its HMAC-SHA256 under your tenant's subkey verifies **over the received bytes**
with the trailing signature member cut out (it is never re-serialized, and the
decision is decoded from those same bytes), and its `tenant_id`, `correlation_id`
and `nonce` match a request you still have outstanding. Anything else is nacked
without requeue, logged as a security event that never carries a signature, and
is never an allow: `check` keeps waiting for the genuine answer until the timeout
(`Options.withTimeout`, default 10 s, then a `NetworkError`).

**What the signature proves.** The key is your tenant's own subkey, which every
producer of that tenant holds. A valid signature proves the response came from a
holder of it — the server or one of your tenant's own producers — and nothing
narrower. Where more than one service of a tenant publishes authorization
requests, each uses its own `AuthzRequester` (so its own private reply queue) and
the broker should deny SDK principals read access on `axiam.authz.request`.

If you supply your own `AuthzRequester.Transport` and it replies to a **named** queue (neither a
broker-named `amq.gen-…` one nor direct reply-to), the operator must list that queue in the
server's `AXIAM__AMQP__AUTHZ_REPLY_QUEUES`, or every check times out.

**Server version.** The AMQP authorization requester requires an AXIAM server of 1.68 or
later (contract 1.68). Such a server signs every authorization response with the tenant's AMQP
subkey and answers on the requester's private `reply_to` queue. A server older than 1.68 ignores
`reply_to` and answers, unsigned, only on the shared `axiam.authz.response` queue, which this
requester never reads: against it every check times out. There is no option to accept unsigned
responses (CONTRACT 1.69 §8): no AXIAM server sends one to a reply queue, so an unsigned response
can only have been published by someone else, and it is discarded and logged. During a rolling
upgrade from a pre-1.68 server, use REST or gRPC authorization until every replica runs 1.68 or
later.

**Discarded responses.** Every discarded response logs one warning with `timestamp`, `exchange`,
`routing_key` (the requester's reply queue), `tenant_id` (the requester's own tenant) and `reason`
(`malformed`, `unsigned`, `signature`, `tenant` or `unknown_request`); never a signature, a nonce,
the key or anything read from the body.

**Threading.** Responses are verified on the RabbitMQ consumer thread, but the future returned by
`checkAsync` is completed on an executor, never on that thread, so a dependent stage may block (for
example by calling `check` again) without stalling the reply queue. Pass your own with
`Options.withExecutor(...)`; otherwise the requester owns a small daemon-thread pool and shuts it
down in `close()`.

## Reactors — AMQP extension actors (`io.axiam.sdk.reactor`, §22)

A **reactor** is your process, subscribed to named hook events on the AXIAM AMQP bus,
answering allow / deny / mutate inside a timeout the server declared. It is AXIAM's answer
to Zitadel Actions and Keycloak SPIs, and the difference is the whole design: those load
third-party code *into* the authorization server, and this keeps it outside, reachable only
through a signed reply schema the server validates before it believes a word of it.

```java
// §8b: build the broker connection through ReactorConnections and the transport
// rules hold by construction — amqps:// only, hostname verification on, and no
// argument anywhere that turns either off.
ConnectionFactory factory = ReactorConnections.connectionFactory(
    "amqps://reactor:secret@broker.internal:5671/%2f",
    Files.readAllBytes(Path.of("/etc/axiam/broker-ca.pem")));  // null for a public CA
Connection connection = factory.newConnection();
Channel channel = connection.createChannel();

ReactorServeOptions options = ReactorServeOptions
    .builder(channel, tenantId, Sensitive.of(subkeyHex))
    .reactorId(reactorId)               // the queue is the server's; we only consume it
    .handler(event -> switch (event.event()) {
        case ReactorEvents.TOKEN_PRE_ISSUE ->
            ReactorDecision.mutate(Map.of("ext.department", "engineering"));
        case ReactorEvents.LOGIN_POST_AUTH ->
            embargoed(event) ? ReactorDecision.deny("embargoed region")
                             : ReactorDecision.allow();
        default -> ReactorDecision.allow();
    })
    .build();

try (ReactorServer server = ReactorServer.reactorServe(options)) {
    Thread.currentThread().join();
}
```

### Transport security (§8b)

`ReactorServeOptions.builder(channel, …)` takes an already-open channel, so the SDK cannot
inspect how it was opened. §8b's requirements used to live only in that method's javadoc —
"its connection MUST have been opened over `amqps://` with a trusted CA" — which meant a
caller who built a `ConnectionFactory` from an `amqp://` URI got a working reactor, no
warning, and signed-but-readable token decisions on the wire.

`ReactorConnections` is the enforcing path:

| Argument | Meaning |
|---|---|
| `uri` | Must be `amqps://` (rules 1 and 5). Every other scheme is refused, and so is a URI that will not parse — a security check must fail closed on an input it cannot read. |
| `customCaPem` | CA bundle for a privately issued broker certificate (rule 2 — the common in-cluster case). Added to the system roots, never substituted for them. |
| `clientCertPem` + `clientKeyPem` | Mutual TLS (rule 3). All-or-nothing: half an identity is refused before dialling. |

Hostname verification is enabled explicitly, because the RabbitMQ Java client leaves it
**off** by default — a certificate that verifies but names a different host is precisely the
attack TLS exists to stop. There is deliberately no verification-skip argument under any
name (rule 4).

Note there is no loopback exception: §8b rules 1 and 5 carry no host carve-out, and the
AXIAM server is TLS-only with no plaintext listener for one to reach.

`ReactorServeOptions` still accepts any channel. Enforcing at construction cannot
retroactively constrain a channel someone else opened, and refusing to serve on one whose
provenance cannot be inspected would break every legitimate custom setup to catch a mistake
`ReactorConnections` already prevents.

### Binding handlers per event (§22.14)

The `switch` above is the shape every multi-event reactor grows, and its `default` arm —
`ReactorDecision.allow()` — answers on behalf of code that never ran. That is the defect
§22.10 rule 2 forbids the *runtime* from committing, relocated into your file where the
rule does not reach it: an operator who set `fail_closed` on the registration has it
defeated there.

`ReactorHandlers` is §22.14's declarative form, and it uses the same annotation mechanism
the §11 `@AxiamRequireAccess` helper already uses:

```java
public final class ClaimsReactor {

    @OnReactorEvent(ReactorEvents.TOKEN_PRE_ISSUE)
    public ReactorDecision enrich(ReactorEvent event) {
        return ReactorDecision.mutate(Map.of("ext.department", "engineering"));
    }

    @OnReactorEvent(ReactorEvents.LOGIN_POST_AUTH)
    public ReactorDecision screen(ReactorEvent event) {
        return embargoed(event) ? ReactorDecision.deny("embargoed region")
                                : ReactorDecision.allow();
    }
}

ReactorHandlers handlers = ReactorHandlers.of(new ClaimsReactor());
ReactorServeOptions options = ReactorServeOptions
    .builder(channel, tenantId, Sensitive.of(subkeyHex))
    .reactorId(reactorId)
    .handler(handlers.handler())
    .build();
```

- **A misspelled event is refused when the annotation is read** — `ReactorHandlers` accepts
  only §22.5 registry names, which is also how it refuses the three hot-path operations
  §22.7 excludes: they are in no registry row. The message names the registry, never the
  exclusions.
- **An unbound event abstains** — the composed handler throws
  `UnboundReactorEventException`, and `ReactorServer` publishes **nothing** for a handler
  that threw, so the registration's `failure_policy` decides (§22.8) exactly as it decides
  a timeout. Never a synthesized `allow`.
- Binding the same event twice throws rather than silently overwriting, and
  `handlers.events()` feeds `ReactorEvents.defaultFailurePolicyFor` so you can see what an
  unreachable reactor costs before you go live.

Lambdas work too — `new ReactorHandlers().bind(ReactorEvents.TOKEN_PRE_ISSUE, fn)` — and
both spellings are governed by the same rules. It is pure sugar: `handler()` returns exactly
the `ReactorHandler` `ReactorServer` already takes. It opens nothing, verifies nothing,
signs nothing, does not filter a patch, and a handler's own throwable reaches the runtime
unwrapped so nothing is published and the log names the real failure.

Register the reactor first — the queue it consumes is declared by the **server**, from a
`POST /api/v1/reactors` registration. See [`examples/reactor`](examples/reactor) for a
runnable one that enriches a token and screens a login.

### Both directions are signed

The server signs the event with the tenant's HKDF-derived AMQP subkey; this SDK signs the
reply with **the same** subkey. An unsigned or stale reply is not a weak reply — the server
discards it as though the reactor had never answered, and the registration's
`failure_policy` takes over.

Everything is §8 v2 verbatim (same key derivation, same constant-time HMAC-SHA256, same
±300 s window, same `key_version` floor of 2) with **one** difference, and it is the one that
costs an implementer a day if it is not stated: a reactor body is signed with
`hmac_signature` **present and set to `null`**, where §8's own two message types omit it.
`ReactorProtocol` is the only place that rule lives, and it is proven byte-for-byte against
the server-generated §22.13 vectors — including the omission rules for `reason`, `patch` and
`require_mfa` (a reply serializing `"require_mfa": false` rather than omitting it produces a
different MAC).

Before your handler runs, the runtime rejects `key_version < 2`, verifies the MAC, checks
freshness in **both** directions, and checks the nonce. A runtime that hands an unverified
payload to user code has already lost.

### Five events, and what each may change

| Event | Mutable fields (the complete allow-list) | Default failure policy |
|---|---|---|
| `token.pre_issue` | **`ext.` namespace only** | `fail_open` |
| `login.post_auth` | — (veto, or `require_mfa`) | `fail_closed` |
| `user.pre_create` | `username`, `email`, `metadata.` namespace | `fail_closed` |
| `user.pre_update` | `username`, `email`, `metadata.` namespace | `fail_closed` |
| `grant.pre_assign` | — (veto only) | `fail_closed` |

An entry ending in `.` is a namespace prefix and needs at least one character after the dot:
`ext.department` and `ext.a.b.c` are in, and `ext.`, `ext`, `extra`, `external_id` and
`evil.ext.department` are not. No standard claim is reachable from `token.pre_issue`, because
none of them begins with `ext.` — a **correctly signed** reply setting `sub` is refused
exactly as a forged one is.

A registration naming no `failure_policy` inherits the **strictest** default among its
events, in either array order (`ReactorEvents.defaultFailurePolicyFor`). A reactor registered
for both `token.pre_issue` and `login.post_auth` can veto a login, so it gets `fail_closed`.

### `authz.check` is not hookable, and never will be

`authz.check`, `authz.check_batch` and `token.introspect` are **absent** from
`ReactorEvents.REGISTRY` and from every constant this SDK exposes — asserted by a test
against the list, not documented by a comment. The reason is arithmetic, not policy: a
reactor round trip is milliseconds and the check path's budget is microseconds. Hooking it
would not produce a slower check, it would produce a different product.

This SDK also offers no interceptor, middleware hook or callback presenting itself as the
reactor equivalent for those operations. An application that needs external input on an
authorization decision writes a **deny grant**, which the engine evaluates in the hot path at
hot-path cost.

### What the runtime will not do for you

- **It will not declare topology.** No `exchangeDeclare`, `queueDeclare` or `queueBind`,
  anywhere — a reactor that can bind is a reactor that can bind itself to
  `*.token.pre_issue` and read another tenant's issuance events. `reactorId(..)` names your
  own queue and no other.
- **It will not synthesize an `allow` for a handler that threw.** Throwing publishes
  *nothing*, and the operator's `failure_policy` decides what that costs. Answering `allow`
  on your behalf would defeat a `fail_closed` setting from inside the library.
- **It will not filter your patch.** A forbidden key goes on the wire as written and the
  server refuses the whole patch. Trimming it silently would leave you believing a field was
  set when it was dropped.
- **It will not reply late.** When your handler returns after `event.timeoutMs()` has
  elapsed, the reply is abandoned — the server stopped listening, and publishing anyway only
  adds load.
- **It will not retry a reply (§16).** A correlation is single-use and a late reply is
  discarded; the recovery mechanism for an unanswered dispatch is the server-side
  `failure_policy`, not a resend. Connection recovery is the RabbitMQ client's, left on.

`close()` is §18-deterministic: it cancels the consumer so no new delivery starts, drains
what is in flight, and is idempotent. §19 telemetry emits one `RequestStart`/`RequestEnd`
pair per dispatch with the event name as the path template — a closed set of five values.

### Listeners

`mode: "listen"` is fire-and-forget observation: the server never waits and never reads a
reply. Pass `.listener(..)` instead of `.handler(..)` — it returns `void`, so a listener
*cannot* publish a reply rather than merely being told not to. Write it idempotently: a
redelivery after a broker hiccup is normal.

### Logging

The signing key is a credential and is wrapped in `Sensitive` — never logged at any level,
never in a reconnect diagnostic. The `payload`, `patch`, `reason` and `decision` are **not**
secrets and stay readable (a handler that cannot inspect the event cannot decide anything),
but they are tenant business data: this SDK never logs the payload, and neither should you at
`info` level. The `nonce`, `correlation_id` and `hmac_signature` are not secrets and may be
logged for correlation.

## OPAQUE (`io.axiam.sdk.opaque`, §23)

`loginOpaque` proves the password to the server without the password — or
anything from which it can be cheaply recovered — ever crossing the wire. The
server stores a **registration record** sealed under a tenant-wide oblivious
PRF seed, and what travels is a blinded group element and a MAC, neither
useful without both.

```java
char[] password = readPassword();
LoginResult result = client.loginOpaque("alice", password);
java.util.Arrays.fill(password, '\0');
```

It takes the same arguments as `login` and returns the same `LoginResult`, MFA
branch included, so switching a tenant to OPAQUE needs no change to how the
result is handled. A runnable end-to-end example, including the fallback and
the enrolment call, is in [`examples/opaque-login`](examples/opaque-login).

Unlike the SRP-6a it replaces, there is no separate server-proof step and
nothing has been dropped: RFC 9807's AKE authenticates the server during the
handshake, so opening `KE2` **is** the proof that it holds the record. The old
contract had to mandate an `M2` check in capitals because skipping it kept only
half the protocol; there is now nothing to skip.

### The protocol is not implemented here

CONTRACT.md §23.1 forbids an SDK from writing its own OPAQUE. SRP-6a was
arithmetic every language can express, which is why `io.axiam.sdk.srp` existed
at ~700 lines of modular exponentiation. OPAQUE is not: it needs an oblivious
PRF, `hash_to_curve`, `expand_message_xmd`, an envelope construction and a
three-message AKE, and eleven independent implementations of that is eleven
chances to be subtly and silently wrong in a way that still interoperates until
it does not.

`io.axiam.sdk.opaque` therefore contains **no cryptography**. It is a JNA
binding to `libaxiam_opaque_ffi`, the same implementation the AXIAM server
links, plus the ownership bookkeeping a binding has to get right.

### Installing

Two things are needed, and both are deliberately optional:

1. **JNA** — `net.java.dev.jna:jna`, declared `<optional>true</optional>` here
   so it does not reach your classpath transitively. A REST/gRPC/AMQP consumer
   whose tenant does not use OPAQUE should not be made to carry a native-access
   library. Add it explicitly to use OPAQUE:

   ```xml
   <dependency>
     <groupId>net.java.dev.jna</groupId>
     <artifactId>jna</artifactId>
     <version>5.19.1</version>
   </dependency>
   ```

2. **The shared library** — a Rust `cdylib` published as a per-platform asset
   on the [axiam release page](https://github.com/ilpanich/axiam/releases), not
   an artifact on Maven Central. Point at it by **absolute** path:

   ```bash
   java -Daxiam.opaque.library=/opt/axiam/libaxiam_opaque_ffi.so ...
   # or: export AXIAM_OPAQUE_LIBRARY=/opt/axiam/libaxiam_opaque_ffi.so
   ```

   A relative value is refused on every platform: it would resolve against the
   working directory. On **macOS and Windows** the property or variable is
   required — JNA's fallback for a bare name is a leaf-name `dlopen` /
   `LoadLibrary`, and the JVM's default `java.library.path` there includes `.`,
   so the SDK never hands JNA a bare name. On **Linux**, `java.library.path` (or
   `jna.library.path`) also works: those searches do not include the working
   directory, with two caveats. An **empty or relative element in `LD_LIBRARY_PATH`**
   (`a::b`, a leading or trailing `:`, `lib`) is read against it, so with no override
   the SDK **refuses** the base name then — OPAQUE is unavailable, with an error naming
   the override — until you fix `LD_LIBRARY_PATH` or set the override; a relative
   `jna.library.path` or a relative `DT_RUNPATH` of the JVM is the deployer's to avoid.
   An override must also name an existing file: JNA keeps searching after an absolute
   path fails, so a path that is not a file is never handed to it. On **Windows** the
   SDK passes `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`
   (JNA's `open-flags` option, which it hands to `LoadLibraryExW`), so the DLL's own
   dependencies resolve from its directory and the system directories, never the
   working directory.

This SDK targets Java 21, where the FFM API (`java.lang.foreign`) is still
preview and would oblige every consumer to build with preview enabled. Raising
the baseline to 22 to avoid one optional dependency would be the larger break.

Ask before you need it:

```java
if (client.opaqueAvailable()) {
    result = client.loginOpaque(user, password);
} else {
    result = client.login(user, new String(password));
}
```

Unlike the `srpAvailable()` it replaces — hard-coded `true` on the JVM because
`BigInteger` and BouncyCastle are always there — this can genuinely answer
`false`. It reports rather than throwing, so an application chooses the
password path up front instead of discovering the gap mid-exchange.

### What this buys, and what it does not

OPAQUE closes holes TLS 1.3 does not:

- a TLS-terminating reverse proxy, ingress controller, CDN or service mesh
  sees every plaintext password today; under OPAQUE it sees `KE1` and `KE3`;
- an accidental request-body log, a heap dump or a crash reporter can no
  longer capture a plaintext password, because the server never has one;
- **a stolen record database is not offline-crackable on its own.** This is the
  substantive gain over SRP: cracking a record also requires the tenant's OPRF
  seed, which is AES-256-GCM encrypted at rest under a key the database does
  not hold.

It does **not** protect against a compromised AXIAM server, and this SDK does
not claim it does.

### Tenant policy, and the errors that are not credential failures

`opaque_mode` is an organization baseline a tenant may tighten:

| mode | `login` | `loginOpaque` |
|---|---|---|
| `disabled` (default) | works | `NetworkError` — the endpoint answers `404` |
| `optional` | works | works |
| `required` | `AuthzError` | works |

Which exception you get is most of what this SDK owns on this path:

| condition | exception | why |
|---|---|---|
| tenant has OPAQUE disabled | `NetworkError` | a property of the tenant, not of any user — fall back to `login` |
| shared library or JNA absent | `NetworkError` | a deployment fact, raised before any request is sent |
| server named a KSF this build cannot perform | `NetworkError` | a configuration problem; substituting one would surface as a wrong password |
| `*/start` response missing `ke2` | `NetworkError` | malformed response |
| envelope did not open / `KE2` did not verify, `mode: required` or absent | `AuthError` | the **whole** of the credential check |
| envelope did not open / `KE2` did not verify, `mode: optional` | whatever `login()` returns or raises | §23.4 rule 7's fallback — see below |
| tenant refuses password login (`login`) | `AuthzError` | the credentials were never examined |

That `AuthError` covers both halves of the mutual authentication: a wrong
password, an account that does not exist, and a server that does not hold the
record are indistinguishable by design. **Nothing is sent to `login/finish` in
that case** (§23.4 rule 7).

### What a failed exchange does next, and what decides it (§23.4 rule 7)

The `login/start` response carries a `mode` field — the tenant's `opaque_mode`,
`"optional"` or `"required"`, never `"disabled"` (that answers `404`). When
`KE2` fails to open, `mode` — and nothing else — decides what `loginOpaque`
does:

| `mode` | what `loginOpaque` does |
|---|---|
| `"optional"` | retries over `POST /api/v1/auth/login` with the same credentials, and returns **that** call's outcome: its `LoginResult` on success, its exception on failure |
| `"required"` | `AuthError`, and the exchange is over — no plaintext retry |
| absent (a server older than the field) | same as `"required"` |
| anything else | same as `"required"` — unrecognised values fail closed |

The `optional` fallback is not a convenience. `optional` is the state a tenant
lives in for as long as its migration takes, and under it an account with no
registration record is the *ordinary* case: every account has none the moment
an operator enables OPAQUE, and acquires one only when its password is next
set. An SDK that treated the failed exchange as final would lock out every user
of the tenant, which would make enabling `optional` indistinguishable from
enabling `required` with nobody enrolled.

Under `required` there is nothing to retry: `/auth/login` answers `403
opaque_required` for every principal in the tenant, so a retry would put a
plaintext password on the wire for nothing.

`mode` is **not** downgrade protection, and this SDK does not present it as
such: a hostile server that wanted the plaintext could answer `404` and get a
fallback whatever it put there. What closes that is `required` itself,
server-side, by refusing `/auth/login` before examining any credential.

`required` refuses **every** principal in the tenant, not only the enrolled
ones. Splitting the response on whether an account has a record would turn
`/auth/login` into an enumeration oracle costing one junk password per name. It
also means `required` locks out anyone not yet enrolled: a record needs the
plaintext password, and a stored Argon2id hash is not invertible, so nobody can
be enrolled retroactively. Operators turn it on last, after a password-reset
campaign.

### Enrolment

The server cannot build a registration record, so any request that **sets** a
password has to carry one. `opaqueEnrollment` produces the `opaque` object for
`POST /api/v1/users`, `/auth/password/change`, `/auth/reset/confirm` and
`/admin/bootstrap`:

```java
OpaqueEnrollment enrolment = client.opaqueEnrollment(newPassword);
request.set("opaque", enrolment.toJson(mapper));
```

The typed management API takes its own type for the same two values; convert with
`toManagementModel()`:

```java
io.axiam.sdk.management.models.OpaqueEnrollment opaque =
        client.opaqueEnrollment(newPassword).toManagementModel(); // CreateUserRequest.opaque
```

Note the arguments that are gone. There is no `identity`: the SRP version
required the account's canonical **username**, and an email there produced a
verifier no login could ever satisfy — and renaming a user invalidated their
verifier outright. A record binds to a credential identifier the server
chooses, so neither is true any more. There is no group or KDF either: those
come from the `register/start` response, so a caller cannot pick a cost the
server will not honour.

Unlike `srpEnrollment` this performs I/O — one `register/start` round trip. The
envelope is sealed under the server's oblivious PRF, so there is no offline
computation that produces a valid record.

### Cost

`loginOpaque` runs the tenant's key-stretching function: Argon2id at 19 MiB and
t=2 by default, which is tens to hundreds of milliseconds of CPU plus that
memory, per login attempt. That cost is the point — it is what makes a stolen
record expensive to attack even by someone holding the OPRF seed. Size thread
pools and request timeouts accordingly; it is not a cost `login` has.
`loginOpaqueAsync` moves it off the calling thread but not off the CPU.

### Cryptographic parameters

The ciphersuite is `OPAQUE-3DH` over **ristretto255** with **SHA-512**,
HKDF-SHA-512 and HMAC-SHA-512, fixed AXIAM-wide. It is not negotiated and not
read from the server: a client that accepted a suite from the endpoint it is
authenticating would be accepting a downgrade.

The key-stretching function *is* the server's to name, per exchange, and is
honoured as given rather than cached or defaulted — a credential enrolled under
one cost keeps working after a tenant raises its policy. `argon2id` and
`scrypt` are accepted; anything else is refused rather than substituted.
Costs outside the bands this SDK will act on (`memory_kib` 8 MiB–1 GiB,
`iterations` 1–10, `parallelism` 1–16, `log_n` 14–20, `r`/`p` 1–16) are refused
too: a server is trusted to name its own policy, not to name a cost that would
wedge every device an account owns.

### Zeroization

`loginOpaque` and `opaqueEnrollment` take the password as a `char[]` so the
caller can clear it, and clear every copy they make of it — including the UTF-8
bytes handed across the ABI. They cannot clear the caller's array; do that
yourself, in a `finally`. If your password arrives as a `String` (from a JSON
body, say), it is already immutable and already copied; the `char[]` signature
is honest about where this SDK's reach ends rather than implying a guarantee it
cannot keep.

The password crosses the ABI as **UTF-8**, explicitly, never through JNA's
`String` mapping — which uses the platform charset unless `jna.encoding` says
otherwise. A password that encoded differently under a different default locale
would derive a randomized password no AXIAM server agrees with, and would
surface as a wrong password on that machine only.

## WebAuthn / passkeys (`io.axiam.sdk.webauthn`, §24)

Six wire operations, two ceremonies, and one thing this SDK deliberately does
not do.

```java
// Enrolment — requires a session (§24.1), refused client-side without one.
WebauthnChallenge challenge = client.webauthnRegisterStart();
String response = /* the authenticator's JSON, verbatim */;
WebauthnCredential credential =
        client.webauthnRegisterFinish(challenge.stateToken(), "Pixel 9", response);

// Sign-in with no username at all — the authenticator picks the account.
WebauthnChallenge signIn = client.webauthnDiscoverableStart(null);
WebauthnLoginResult result =
        client.webauthnDiscoverableFinish(signIn.stateToken(), assertionJson);
```

**The server chooses every option and verifies every response; this SDK passes
both through byte-for-byte** (§24.0). `WebauthnChallenge.challenge()` is a raw
`JsonNode`, not a modelled type: no defaulting, no validation-that-rejects, no
re-encoding. A client that "helpfully" filled in a missing field would be
overriding a policy decision it cannot see, and one that re-serialized a
response would risk corrupting a signed buffer to no purpose.

### The two authentication ceremonies are different flows (§24.2)

`webauthnAuthenticateStart`/`Finish` is a **second factor** — it continues a
`login()` that answered `mfaRequired` with `"webauthn"` among its methods, and
the challenge token names the user so the server can send an `allowCredentials`
list. `webauthnDiscoverableStart`/`Finish` is a **primary factor**: nothing
precedes it, `allowCredentials` is empty, and the assertion itself identifies
the user. They are not one operation with an optional token — merging them
reproduces a bug the server already fixed.

One difference a reactor author will ask about: `discoverable/finish` fires the
`login.post_auth` hook event (§22.5) and `authenticate/finish` does not. The
latter continues a login that was already gated at its password step; the former
has no such step to have been gated at.

### Android, via the §24.6a JSON bridge

Android's Credential Manager is a string-in / string-out API, which is exactly
why this artifact stays a plain JVM library with **no AAR and no Android
dependency**:

```kotlin
// build.gradle.kts
implementation("io.github.ilpanich:axiam-sdk:<version>")
implementation("androidx.credentials:credentials:1.3.1")
implementation("androidx.credentials:credentials-play-services-auth:1.3.1")

val challenge = client.webauthnRegisterStart()

val response = CredentialManager.create(context).createCredential(
    context,
    CreatePublicKeyCredentialRequest(
        requestJson = challenge.requestJson(),   // verbatim
    ),
) as CreatePublicKeyCredentialResponse

client.webauthnRegisterFinish(
    challenge.stateToken(),
    "Pixel 9",
    response.registrationResponseJson,                    // verbatim
)
```

Sign-in mirrors it: `webauthnDiscoverableStart(null)`, then
`GetPublicKeyCredentialOption(requestJson = challenge.requestJson())`,
then `webauthnDiscoverableFinish(challenge.stateToken(),
credential.authenticationResponseJson)`.

`webauthnRegisterFinish` and both `*Finish` calls accept the platform's JSON as
a `String` for precisely this reason. Passing something that is not JSON, or is
not a JSON object, raises `AuthenticationError` client-side — the SDK will not
POST a body it knows the server cannot verify.

### Two error rows that are not the §2 defaults (§24.4)

- A **403 from `register/finish`** is the tenant's *attestation policy*
  rejecting this particular authenticator. The server's message is the only
  place that says which one would be accepted, so it is lifted into the
  `AuthorizationError`'s message rather than discarded. Show it.
- A **503 from `register/start`** means the policy needs FIDO metadata the
  server cannot reach. That is a configuration state, not a transient one, and
  it is **not retried** — the second documented exception to §16 after §20's.

Session cookies: as of contract 1.28 both `*/finish` authentication calls set
the `axiam_access` / `axiam_refresh` / `axiam_csrf` triple alongside the token
body, so a completed ceremony leaves the client signed in for every
cookie-driven call that follows (§24.3).

Worked end to end in [`examples/webauthn-passkeys`](examples/webauthn-passkeys).

## Account lifecycle and MFA enrolment (`io.axiam.sdk.account`, §25)

Nine operations covering the things a user does to their own account — none of
which is administration, and all of which were previously reachable only by
hand-rolling HTTP.

```java
LoginResult result = client.login("alice@example.com", password);

if (result.mfaSetupRequired()) {
    // The third outcome. The tenant requires MFA, this account has none, and
    // the server handed back a setup token to finish with. There is no session
    // yet — the token IS the credential.
    Sensitive setupToken = result.setupToken();
    MfaEnrollment enrollment = client.mfaSetupEnroll(setupToken);
    renderQr(enrollment.totpUri().expose());
    result = client.mfaSetupConfirm(setupToken, code);   // completes the LOGIN
}
```

`LoginResult` gained two components rather than changing shape, so every
pre-1.28 call site still compiles: the 3-argument constructor remains, and
answers `false` for the new flag. **Handle the new outcome anyway.** A tenant
that turns on required MFA will start returning it, and a client that only
branches on `mfaRequired()` will report a successful login that has no session.

`mfaSetupConfirm` adopts credentials exactly as `login()` does, because it *is*
the completion of a login (§25.2 rule 2). `mfaEnroll`/`mfaConfirm` are the
voluntary pair, from inside an existing session, and they do **not** clear the
§17 decision memo — the subject has not changed, and discarding a warm memo on
an unrelated profile action costs a round trip on every check that follows.

Both halves of an `MfaEnrollment` are `Sensitive`, and the second one matters:
the `otpauth://` URI *contains* the secret (§25.3). Wrapping the bare secret and
then logging the URI leaks the same bytes.

### Password reset, and the two things it will not tell you

```java
client.requestPasswordReset(new PasswordResetRequest("alice@example.com"));
// returns void, whether or not that address has an account

PasswordResetContext context = client.passwordResetContext(token);
if (context.opaque() != null) {
    // This tenant runs §23. Build a registration record from these parameters;
    // a plaintext password would be refused, and refused late (§25.4 rule 1).
}
client.confirmPasswordReset(new PasswordResetConfirmation(token, newPassword, tenantId));
```

`requestPasswordReset` returns nothing and throws nothing on an unknown address,
and this SDK exposes no way to tell the two cases apart. That is not an omission
to improve on: a client that surfaced a "no such user" state — even one inferred
from timing — would turn the endpoint into the account-enumeration oracle its
uniform response exists to prevent. Likewise a `404` from
`passwordResetContext` means unknown, expired **or** already-consumed, and the
SDK does not distinguish them either (§25.4 rule 3).

`verifyEmail` and `resendVerification` are unauthenticated — a user whose
address is unverified may have no session at all — and carry the tenant as a
**body** field, since §12.1 rule 2's `?tenant_id=` convention is scoped to
`/oauth2/*`.

### Two resends, and picking the wrong one is silent (§25.7)

```java
client.resendVerification(email, tenantId);   // anonymous caller
client.resendOwnVerification();               // signed-in caller
```

Use the second whenever you have a session.

`resendVerification` takes an address from an *unauthenticated* caller, so it
returns normally whatever happens — unknown address, already verified, over the
daily limit. That constancy is the point: anything else is an oracle for which
addresses have accounts.

`resendOwnVerification` is for a caller signed in to the account it is asking
about. It takes **no address at all** (the server reads it off your own record,
and a parameter would let a session mail an arbitrary one) and it says what
happened:

```java
try {
    client.resendOwnVerification();       // minted and enqueued
} catch (ConflictError e) {
    // 409 — already verified, or this account may not be sent one
} catch (NetworkError e) {
    // 429 — the daily resend limit
}
```

A profile page that called the *first* one reports success while doing nothing,
which is the bug this pair exists to separate. This SDK does not fall back from
the second to the first on either failure — that would turn both back into a
normal return with an extra round-trip. And returning means *enqueued*: delivery
is asynchronous and can still fail at the provider.

### Organization-level principals (§5.2)

A completed `LoginResult` also reports whether the account is an
**organization-level** principal — one whose record lives in its organization's
reserved tenant, so its global grants apply in every tenant of that
organization:

```java
LoginResult result = client.login(email, password);
if (result.organizationLevel()) {
    // Acts on any tenant of its organization by sending a different
    // X-Tenant-ID on the next request. No re-login: it already is a
    // principal of every tenant there.
}
```

Check it *before* offering a tenant switch. An ordinary tenant principal is a
principal of exactly one tenant, and changing the header for one of those
produces a `403` — so a UI that offers the switch to everyone has turned a
distinction the server made into a failure the user discovers. `false` against a
server older than contract 1.31, which is the safe reading of absent.

#### Signing one in (§5.2.1)

The reserved tenant has a fixed slug, `organization`, the same in every
deployment — so signing in as an organization-level principal needs no new
surface, only the ordinary factory:

```java
AxiamClient client = AxiamClient.builder("https://iam.example.com", "organization")
        .orgSlug("globex")
        .build();
LoginResult result = client.login("root@example.com", password);
```

Prefer that form. The server also reads a login body naming *no* tenant as "the
organization's own scope", but §5 rule 2 still requires a tenant on the
`X-Tenant-ID` header of every request after the login, so the client needs one
either way.

What §5.2.1 forbids is the third possibility: an empty-string slug. Nothing can
carry one, so `tenant_slug: ""` resolves nothing — and on
`/auth/opaque/login/start` it fails on the workspace *before* the tenant's
OPAQUE mode is read, so the `404` that means "OPAQUE is not offered here" never
arrives and this SDK has no fallback to take. Sign-in then fails even against a
tenant with OPAQUE disabled. `builder(baseUrl, tenantId)` already rejected a
blank tenant; `orgSlug` now rejects one too.

Worked end to end in [`examples/account-lifecycle`](examples/account-lifecycle).

## Provider links, step-up and link offers (§38, contract 1.75)

The released operations are unchanged; these are added, each with an `Async` twin.

- **One proof, chosen by you.** `startProviderLinkWithProof`, `unlinkProviderWithProof` and
  `linkProviderIdTokenWithProof` take a `LinkProof`: `LinkProof.password(...)` or
  `LinkProof.stepUpToken(...)`. The SDK never picks one, keeps one or starts a step-up after a `403`.
- **Step-up.** `listMyProviderLinks()` says how the account confirms a change (`stepUp()`, per link
  `canStepUp()`, and `firstPassword()` when it cannot). An account without a password calls
  `startProviderLinkStepUp`, sends the browser to `authorizeUrl()`, and passes `state` and `code`
  from the return to `completeProviderLinkStepUp` on the same `AxiamClient`.
- **Native link.** `startNativeProviderLink` returns a `nonceSha256` for the provider's SDK; pass the
  `nonce` and `state` to `linkProviderIdTokenWithProof`.
- **Errors.** A `403` is an `AuthzError` with `errorCode()` `step_up_required` or
  `step_up_unavailable`, `reasonCode()` and `serverMessage()`. Whether an account without a password
  can set one by 'forgot password' depends on its providers. Show the server's message, or use
  `firstPassword()`; do not add advice of your own. What a person can do next depends on the reason
  code: `sign_in_too_old`, sign out at the provider and try again; `sign_in_time_missing` or
  `provider_cannot_prove_sign_in`, another linked provider or a password (set with an
  administrator's help); `managed_by_provider`, only an administrator. A step-up return may carry
  `error` instead of `code` (`another_identity`, `sign_in_time_missing`, `sign_in_too_old`,
  `provider_error` or the provider's own): an open set. A refused completion uses up its `state`,
  and a step-up start for an account that has a password is answered `400`.
- **Managed accounts.** `listMyProviderLinks().managed()` is `true` when a provider manages the
  account: it changes none of its links itself, and the server says so with `403`
  `managed_by_provider`. Show the server's message and offer no other way. The SDK refuses nothing
  locally: an administrator's invitation still works.
- **Link offers.** A federation sign-in (`ssoComplete`, `ssoCompleteOauth2`, `ssoCompleteHandoff`)
  whose address already has an account is still refused with `409`; `AuthzError.linkOffer()` may now
  carry an offer. `getProviderLinkOffer` describes it, `declineProviderLinkOffer` deletes it and
  `acceptProviderLinkOffer` links it after an ordinary sign-in on the same `AxiamClient`, second
  factor included. An offer does not mean that the account has a password. The SDK never signs in,
  accepts or declines on its own. If your application has its own callback page instead (the SAML
  and Apple returns), read `axiam_link_offer` beside `error=account_exists`, comparing `state` first.

```java
Sensitive offer;
try {
    client.ssoComplete(state, code);
    return;
} catch (AuthzError refused) {
    offer = refused.linkOffer();
    if (offer == null) {
        throw refused; // no offer: an ordinary refusal
    }
}
ProviderLinkOffer who = client.getProviderLinkOffer(offer);
// Show who.providerName() and BOTH who.externalName() and who.externalAccount()
// before asking for a password.
client.login(who.email(), password); // and verifyMfa if asked
ProviderLinkResult linked = client.acceptProviderLinkOffer(offer, null);
```

A `409` with `signed_in_to_another_account` leaves the offer valid: sign in with the other account on
the same `AxiamClient`. Do not call `logout()` first; it clears every cookie, the offer's browser
binding included. `link_offer_invalid` means the offer is gone: start the provider sign-in again.

## Pushed Authorization Requests (§26, RFC 9126)

PAR moves the authorization request off the browser. Instead of putting `scope`,
`redirect_uri`, `state` and the PKCE challenge into a URL the user agent
carries, the client POSTs them straight to AXIAM over an authenticated back
channel and puts an opaque `request_uri` in the redirect.

```java
OidcConfiguration config = client.oidcDiscover();
if (config.pushed_authorization_request_endpoint() == null) {
    // §26 is optional; fall back to the plain oidcBegin redirect.
}

AuthorizationRequest begun = client.oidcBegin(config, redirectUri, "openid profile", null);
PushedAuthorizationRequest pushed =
        client.oidcPar(config, begun, redirectUri, "openid profile", null);

redirect(pushed.url());   // exactly ?client_id=…&request_uri=…
```

Three things worth knowing:

- **The server answers `201`,** not `200` — RFC 9126 §2.2 specifies *Created*. A
  success predicate written `== 200` treats every successful push as a failure.
- **The redirect URL carries exactly two parameters.** The server refuses a
  request that mixes a `request_uri` with inline authorization parameters rather
  than merging them; merging is where parameter confusion lives (§26.2 rule 2).
  Any query the discovered `authorization_endpoint` already carried is dropped.
- **`oidcBegin` still owns `state`, `nonce` and the PKCE pair.** There is no
  second generator (§26.2 rule 1), and `PushedAuthorizationRequest` carries all
  three straight through to the exchange.

The push is **not retried** on a 5xx or a transport failure: it is a POST that
creates server state, so it falls outside §16.2's read-only eligibility exactly
as `oidcExchange` does. The safe recovery is a fresh push, which costs one round
trip and cannot double-consume anything. The `requestUri` is `Sensitive` because
between the push and the redirect it is a bearer handle to a fully-formed
authorization request (§26.5).

A **FAPI 2.0 client has no alternative**: `profile: "fapi2"` refuses a
registration that does not set `require_par`, so such a client cannot authorize
any other way (§21.1).

### `dpop_jkt` (contract 1.42, RFC 9449 §10.1)

A six-argument overload pushes the JWK thumbprint of the DPoP key the client
will present at the token endpoint:

```java
PushedAuthorizationRequest pushed = client.oidcPar(
        config, begun, redirectUri, "openid profile", null, dpopJkt);
```

That binds the authorization code to the key when the request is *created*,
before the browser sees anything. Without it the binding is only established at
redemption, so a code intercepted in the front channel can be redeemed by
whoever holds *a* DPoP key rather than only by the client that started the flow
(RFC 9449 §10).

The thumbprint is **caller-supplied**. This SDK implements the resource-server
half of DPoP — `DpopVerifier`, all ten §21.7.2 checks — and ships no client-side
proof generator, so it holds no DPoP key of its own and will not invent a
thumbprint. Pass the RFC 7638 SHA-256 thumbprint of the same public key whose
proofs accompany the token request, or pass `null`/omit the argument and no
`dpop_jkt` field is sent at all (absent and empty are different requests to the
server).

`request_uri` is **not** exposed, and will not be. RFC 9126 §2.1 makes it the
one authorization parameter a client MUST NOT push — a pushed `request_uri`
chains one PAR record to another. Contract 1.42 added it to the wire schema so
the server can *refuse* it; a client that can send it is a client that can build
the attack.

Worked end to end in [`examples/par-login`](examples/par-login).

## RFC 7592 client configuration (§28.12)

A client that registered itself through `POST /oauth2/register` (RFC 7591)
receives, once, a `registration_client_uri` and a `registration_access_token`.
With those two it can read, replace and delete **its own** registration:

```java
Sensitive token = loadStoredRegistrationToken();   // never a literal
ClientRegistration current = client.readClientRegistration(registrationClientUri, token);

// update is a FULL replacement: start from the read, change what you mean.
ClientRegistration updated = client.updateClientRegistration(registrationClientUri, token,
        current.toBuilder().clientName("Agent v2").build());

// The token ROTATED. Persist it before doing anything else: the old one is dead.
store(updated.registrationAccessToken());

client.deleteClientRegistration(registrationClientUri, updated.registrationAccessToken());
```

- **The URI is used verbatim, and only at this client's AXIAM.** A URI whose
  scheme, host or port differs from the base URL — or an `http` URI unless the base
  URL is `http` on a loopback host — is refused with a local `ValidationError`
  before any request: the token is a bearer, and following a URI elsewhere would
  hand it to whoever wrote the URI.
- **Not the SDK's session.** The requests carry `Authorization: Bearer <token>`
  and nothing else of this client — no cookie, no SDK access token, no CSRF header,
  no redirect followed — and a `401` never triggers the §9 refresh.
- **The update body** drops `registration_access_token`, `registration_client_uri`,
  `client_secret_expires_at`, `client_id_issued_at` and `client_secret`, and keeps
  every member this SDK does not name (`ClientRegistration.extra()`, e.g. the CIBA
  `backchannel_*` members), so a read-modify-write deletes nothing by accident.
- **Update and delete are never retried**; the read follows §16 but never on a
  `4xx` other than `408`/`429`. Errors with an `error` member are
  `OAuthProtocolError` at any status (`invalid_token`, `invalid_client_metadata`, …);
  `error_description` is optional.
- `registrationAccessToken` and `clientSecret` are `Sensitive`. `*Async` companions
  exist for all three.

## CIBA — backchannel authentication (§33)

A client that already knows whom it wants to authenticate asks AXIAM to
authenticate that user **on another device**; AXIAM notifies the user, who approves
or refuses on the console. The client collects the tokens at the token endpoint —
by polling, or once after AXIAM *pings* it. The client always authenticates, with
the credential this client was built with (`oidcClientSecret`, or the §6.1 client
certificate for a `tls_client_auth` client); a client with neither is refused
locally.

**Poll mode:**

```java
CibaInitiateResponse started = client.cibaInitiate(
        CibaInitiateRequest.builder("openid profile", CibaUserHint.loginHint("ada"))
                .bindingMessage("W4SCT")      // what the user sees, to tell your request apart
                .build());
try {
    OidcTokenSet tokens = client.cibaAwait(started);   // interval, slow_down, deadline handled
    store(tokens);                                       // consume first: a request redeems once
} catch (OAuthProtocolError e) {
    if (e.isAccessDenied()) { /* the user said no */ }
    else if (e.isExpiredToken()) { /* nobody answered in time */ }
    else throw e;
}
```

`cibaInitiate` is **never retried** (each call may notify a person); a lost answer
is a request you let expire. **A success proves nothing about the user** — AXIAM
answers an unknown or locked user exactly like a real one, and only `expired_token`
tells you nobody answered. `cibaAwait` waits one `interval` before the first poll,
adds 5 s per `slow_down` for good, treats a transport failure, `5xx` or `429` as one
more interval, and raises `expired_token` itself at `receivedAt + expiresIn`. It
takes an injectable `CibaClock` for tests, and does not adopt the tokens as this
client's credential.

**Ping mode** — answer the ping first, then poll once:

```java
Sensitive notificationToken = Sensitive.of(randomUrlSafeToken());   // you mint it
CibaInitiateResponse started = client.cibaInitiate(
        CibaInitiateRequest.builder("openid", CibaUserHint.loginHint("ada"))
                .pingMode(notificationToken).build());

// In your notification endpoint (e.g. a Spring controller):
Sensitive authReqId = client.cibaHandlePing(httpHeaders, requestBody, notificationToken);
respondNoContent();                       // answer 204 BEFORE redeeming
OidcTokenSet tokens = client.cibaPoll(authReqId);
```

`cibaHandlePing` performs no I/O: it requires exactly one `Authorization: Bearer`
header whose token matches in constant time (`MessageDigest.isEqual`) — else an
`AuthError` naming no value — and a JSON body with a non-empty `auth_req_id` — else
a `ValidationError`. A ping says only that the request was *decided*; the outcome
comes from `cibaPoll`. If no ping arrives within half of `expiresIn`, fall back to
`cibaAwait`.

**Signed form** (a client registered with
`backchannel_authentication_request_signing_alg`, required of a `fapi2` client):

```java
CibaRequestSigner signer = CibaRequestSigner.fromPem(
        CibaSigningAlg.EDDSA, Sensitive.of(pkcs8Pem), "client-key-1");   // or PS256, ES256
client.cibaInitiate(CibaInitiateRequest.builder("openid", CibaUserHint.loginHint("ada"))
        .bindingMessage("W4SCT").signer(signer).build());
```

The algorithm and the key are both yours — no default for either — and a key that
cannot sign under the algorithm is refused at construction. The form then carries
only the client authentication and `request`, a JWS whose claims are every member
(with `requested_expiry` as a number), `iss` = client id, `aud` = issuer,
`iat` = `nbf` = now, `exp` = now + 5 min and a fresh 256-bit `jti`.

`auth_req_id`, the notification token, the signing key and the `request` string are
`Sensitive` or never rendered. `login_hint_token`, `user_code` and `request_uri`
have no parameter: AXIAM refuses them. `cibaInitiate`, `cibaPoll` and `cibaAwait`
have `*Async` companions; `cibaHandlePing` is synchronous.

## Management API (§27)

The administrative surface: 218 operations across 30 namespaces — users, groups,
roles, permissions, resources, scopes, service accounts, certificates, CA
certificates, PGP keys, webhooks, OAuth2 clients, federation, notification rules,
e-mail config, settings, SCIM tokens, reactors, WebAuthn policy, audit, privacy,
organizations, tenants, platform, directory (§30), SAML (§29), SSF (§32), SCIM
targets (§31), network segments and RADIUS reply profiles (§36) and e-mail templates.

The namespace handles sit **directly on the client** —
`client.serviceAccounts().rotateSecret(id)`, the form §27.3's Java row shows — and
the same 30 handles are also reachable behind one accessor,
`client.management()` (§27.2 rule 4), which reads better where a call site is
already dense with §1 methods. The two forms are **equivalent**: the direct
methods forward to `management()`, so rule 4's "where an SDK offers both, the two
MUST return equivalent handles" holds structurally rather than by two code paths
agreeing, and the suite asserts it by comparing the method, path and query each
actually puts on the wire.

It is **generated** from the vendored `management-registry.json` and
`openapi.json` by `scripts/gen_management.py`, and the generated output is
committed. A CI job re-runs the generator with `--check` on every pull request,
so the committed surface and the vendored contract cannot drift apart.

```java
try (AxiamClient client = AxiamClient.builder(baseUrl, "acme").orgSlug("acme").build()) {
    client.login(admin, password);

    // A namespace handle is a view over this client's session, not a
    // connection. Acquiring one performs no I/O (§27.2).
    Page<UserResponse> page = client.users().list(PageRequest.of(25));

    // Or reach the same handles behind one accessor.
    Page<UserResponse> same = client.management().users().list(PageRequest.of(25));

    // page.total() is the size of the WHOLE set, not of this page (§27.4 rule 4).
    System.out.println(page.items().size() + " of " + page.total());

    // listAll walks to exhaustion, stopping on an empty page even if the
    // server's total disagrees.
    List<Role> all = client.roles().listAll(PageRequest.of(100));

    // The server filters, before offset/limit, so total counts MATCHES.
    Page<UserResponse> found = client.users().list(PageRequest.matching(25, "ada"));
}
```

Eight things worth knowing:

- **The client's org and tenant are implicit.** A route with `{org_id}` or
  `{tenant_id}` in it takes them from the client (§27.4 rule 3). The handles
  that carry such routes — and only those — expose `.inOrg(id)` / `.forTenant(id)`
  to name a different one for a single call; each returns a new handle and
  leaves the original alone. Where `{tenant_id}` names the tenant being
  *administered* rather than the calling context — `tenants`, and the signing
  CAs under `caCertificates` — it is an ordinary argument instead, and
  `client.resolvedTenantId()` is what you pass it.
- **A sparse update sends only what you set.** Bodies whose components are all
  optional have a builder, and a field the builder was not given is absent from
  the JSON rather than sent as `null` — which the server reads as "clear this"
  (§27.4 rule 5). Replacement bodies have no builder: their canonical
  constructor takes every component, so forgetting one is a compile error.
- **Three statuses are classified, and each stays what it was.**
  `NotFoundError` (404) and `ConflictError` (409) are `AuthzError`s;
  `ValidationError` (400/422) is a `NetworkError`. Each inherits the parent §2
  already gave its status, so existing `catch` blocks keep working and code that
  wants the distinction can ask for it (§27.4 rule 7). `ValidationError.fields()`
  carries the server's per-field detail when it sent any.

  404 sorts under `AuthzError` because on a multi-tenant surface "does not
  exist" and "is not yours" are *deliberately* the same answer — a server that
  distinguished them would let a probing caller enumerate another tenant's
  objects.
- **Only GETs are retried.** A create that times out is reported, never repeated
  — one retried `POST` is two roles (§27.4 rule 8).
- **One-time secrets are `Sensitive`.** A generated private key, a fresh client
  secret, a SCIM provisioning token: returned by exactly one call and never
  again, redacted from `toString()` and from every JSON rendering, and reachable
  only through the explicit `expose()` (§27.5). Write it down before doing
  anything else that could fail.
- **A management call with no session never reaches the network.** It fails
  locally with an `AuthError` naming the missing session (§27.4 rule 1).
- **`search` is on the page request, and the server does the filtering**
  (§27.4 rule 4). `PageRequest.matching(25, "ada")` puts the term where
  `offset` and `limit` already live, and that is what makes `listAll` carry it
  across the whole walk — a walk that filtered its first request and not the
  rest would return the matches followed by the unfiltered tail. `total()`
  counts matches rather than rows, because the server applies the term before
  paging. A blank or whitespace-only term is the same request as none, so a box
  that fires on every keystroke does not ask a different question once it has
  been cleared; and the server's length cap is deliberately not copied here,
  because a client-side truncation the server would not have made is a silently
  different query.
- **Three fields arrived with contract 1.31, and each `null` means something
  specific** (§27.11). `Tenant.kind()` is `null` on a row written before
  organization scope existed — read it as `standard`.
  `MtlsTrustAnchorResponse.trustedAnchors()` is `null` when nothing was
  reloaded, which is *not* zero: "the listener trusts no CAs" and "there was no
  listener to ask" are different states, and only one is a problem.
  `restartRequired()` can be `true` beside a number (another listener could not be
  reloaded), so do not derive one from the other; `message()` explains.
  `Certificate.boundServiceAccountId()` is resolved by `certificates().list()`
  and `null` on `get`; the SDK does not issue a second request to fill it in.

  Generated enums also gained an `UNKNOWN` constant. A value this SDK's copy of
  the spec does not list now decodes to it rather than failing the whole
  response — a closed enum would turn the next `kind` or `status` the server
  adds into a parse error on an entire `list`, taking down every record on the
  page over one field of one of them. `UNKNOWN` is never sent: carrying an
  unrecognised value back into a write is refused locally with a
  `ValidationError` naming the field, before any request (§34.2 P12.2), and
  rendering the body for a log line still works. SSF event types are not an enum
  at all: they are strings (§32.2), so an event-type URI this SDK has not seen
  keeps its value; `io.axiam.sdk.ssf.SsfEventTypes` names the known ones.

Worked end to end in
[`examples/management-basics`](examples/management-basics).

### Declarative manifests (§27.6)

`client.management().manifest()` takes a description of the tenant you want and
reconciles toward it.

```java
ManagementManifest manifest = ManagementManifest.builder()
        .resource("docs", "documents", "collection")
        .scope("docs", "draft", "draft", "Unpublished work")
        .permission("read", "document:read", "Read a document")
        .role("editor", "Editor", "Edits documents")
        .grant("editor", "read", null, "draft")
        .group("staff", "Staff", "Everyone", "editor")
        .build();

ManagementPlan plan = client.management().manifest().plan(manifest);   // reads only
if (!plan.isConverged()) {
    ApplyReport report = client.management().manifest().apply(manifest);
}
```

- **`plan` writes nothing.** Every request it makes is a read, so it is safe to
  run against production to find out what an `apply` would do.
- **Ordering is derived, not declared.** Resources before their scopes,
  permissions before the grants that name them, roles before the assignments;
  the builder checks back-references as they are made, so a grant naming a role
  that no `role(...)` call has declared is refused at `build()` — before any
  request.
- **Omission is never deletion, with one exception: role bindings.** A manifest
  states what should exist, and `apply` deletes no role, subject or resource
  (§27.6 rule 4). This SDK has no pruning option.
- **The scopes listed for a role are the complete list (contract 1.75).** A
  subject may hold one role on several resources and tenant-wide:

  ```java
  .assignRole("alice", ManagementManifest.RoleBinding.scoped("editor", "docs"))
  .assignRole("alice", ManagementManifest.RoleBinding.scoped("editor", "archive"))
  ```

  For each subject **and** role the manifest names, `apply` **removes** that
  subject's assignments of the role on any scope it does not list, including
  ones made outside the manifest. They show in the plan as
  `Change.REMOVE`; run `plan` first and read them. A role the subject's bindings
  do not name, and a subject with no bindings, are left alone. Moving a role is a
  `Create` and a `Remove`, in that order, so nobody loses access both states
  give; if the `Remove` fails, the subject holds both until the next `apply`.
- **`tenant_scope`.** A manifest cannot state it. A new assignment of a role the
  subject already holds carries the existing one; when the existing ones differ,
  `plan` throws a `ValidationError` and the assignment is made with
  `roles().assignTo...`. A role the subject did not hold is assigned without one,
  which in an organization's scope reaches every tenant.
- **Moves and second scopes need AXIAM 1.8.0 or later.** An
  older server answers `409` to the `Create`; `apply` stops there and the subject
  keeps what it had.
- **`apply` stops at the first failure and does not roll back** (§27.6 rule 7).
  Everything before the failure stands; everything after it is reported as
  `NOT_ATTEMPTED`. An automatic rollback would be a second unreviewed batch of
  writes issued at exactly the moment the tenant is in an unknown state.
- **Applying twice is applying once.** A converged tenant plans nothing and
  takes no writes.
- **`network` (§27.6.2, contract 1.62).** `networkPolicy(cap)`, `networkSegment(...)`
  and `networkProfile(...)` describe the tenant's Session-Timeout cap, its segments (keyed by
  site + kind + name, the wire `access` / `quarantine`) and each segment's reply profile.
  They are written in that order; `filter_ids` compares as a set (a list that repeats a
  name is refused before any request); a stated value is compared with the profile as read
  (the effective, clamped one), so a timeout above the cap is an `Update` that the server
  then refuses with a `403`, which `apply` reports and stops on. A `409` stops it the same
  way, with the server's `reason_code` on `ApplyReport.StepOutcome.reasonCode()`; nothing is
  retried. The namespace needs a human caller. This SDK's manifest has no pruning for any
  namespace, so a segment the manifest does not state is left alone.

Worked end to end in
[`examples/management-manifest`](examples/management-manifest), and combined
with §6.1 mTLS for a full device provisioning lifecycle in
[`examples/device-mtls-provisioning`](examples/device-mtls-provisioning).

## Directory, SAML, SSF and SCIM targets (§29 – §32)

Four §27 namespaces with rules worth reading before the first write. Each
operation's Javadoc repeats the contract's call-site notes.

**Directory (§30).** `directory().update` is sparse, and `null` is a value for the
two group members: not calling a setter keeps the stored value, calling it with
`null` sends JSON `null` and **clears** it. Moving the connection (`url`,
`start_tls`, `bind_dn`, `trust_anchors_pem`) requires the bind secret again — the
SDK holds no copy to re-send.

```java
client.directory().update(UpdateDirectoryConfig.builder()
        .groupFilter(null)                          // {"group_filter":null}: clear it
        .build());
client.directory().update(UpdateDirectoryConfig.builder()
        .url("ldaps://dc2.corp.example")
        .bindSecret(Sensitive.of(bindSecret))       // required with a connection move
        .build());

// set is a replacement: start from the read (bind_secret absent = keep it).
SetDirectoryConfig body = ReplacementBodies.from(client.directory().get());
```

The directory attribute mapped to `user_attribute_map.external_id` is what binds an
AXIAM account to its directory entry, so it must be one users cannot write on their
own entry. Keep the defaults, `entryUUID` / `objectGUID`.

`DirectoryConfig` has no secret member, and a `bind_secret` in a response is
dropped. `linkAccount` signs the account's owner out everywhere; `delete` stops the
directory and nothing else.

**Federation configurations (§27.15 note 8).** `federation().updateConfig` follows
the same rule for its ten nullable members — `metadata_url`, `idp_signing_cert_pem`,
`idp_metadata_signing_cert_pem`, `provider_slug`, the three OAuth2 endpoints,
`apple_team_id`/`apple_key_id` (cleared together) and `button_icon`: unset on the
builder is not sent and keeps the stored value, `null` sends JSON `null` and clears
it. `allow_sha1_signatures` and `idp_metadata_signing_cert_pem` (SAML only) are sent
only when you set them; a response from a server older than 1.0.0 reads
`allowSha1Signatures()` as `false`.

```java
client.federation().updateConfig(id, UpdateFederationConfigRequest.builder()
        .idpMetadataSigningCertPem(null)            // {"idp_metadata_signing_cert_pem":null}
        .build());
```

**SAML service providers (§29).** Import an SP's metadata into a draft, review it,
create it — the draft is accepted unchanged:

```java
SamlSpMetadataDraft draft = client.saml().parseSpMetadata(
        ParseSamlSpMetadata.fromUrl("https://sp.example/metadata"));   // or fromXml(...)
SamlServiceProvider sp = client.saml().createServiceProvider(draft.serviceProvider());
```

Exactly one of `metadata_url` / `metadata_xml`: both or neither is a local
`ValidationError`. `updateServiceProvider` is a replacement (an omitted member takes
its default) — `ReplacementBodies.from(sp)` is the read-modify-write form.
`SamlIdpCredential` carries no key, `getIdp` is never cached, and its
`activeCredentialId()`/`nextCredentialId()` are `JsonNullable`: JSON `null` (an empty
slot) stays distinct from an absent member.

**SCIM targets (§31) and SSF streams (§32)** are replacements whose write-only
secret (`credential`, `authorization_header`) is kept when absent — unless the write
moves its URL, which then needs it again:

```java
ScimTargetResponse target = client.scimTargets().get(id);
ScimTargetInput t = ReplacementBodies.from(target);       // credential absent: kept
client.scimTargets().update(id, new ScimTargetInput(t.auth(), t.baseUrl(), null,
        DeprovisionPolicy.DELETE, t.enabled(), t.expectedUpdatedAt(), t.name(),
        t.pushGroups(), t.scope(), t.userNameFrom()));   // 409 if written since the read

SsfStreamInput s = ReplacementBodies.from(client.ssf().getStream(streamId));  // header kept
```

No response type has a member for the secret, and one met in a response is
dropped. `scimTargets().delete` deprovisions nothing downstream; `reconcile`
answers `202` and its outcome is on `state`. Unknown enum values and unknown
`auth.type`/`scope.type` decode (as `UNKNOWN` / `ScimTargetAuthUnknown`) and are
never sent: a write carrying one is refused locally, before any request. None of the writes is retried.

## SSF receiver (`io.axiam.sdk.ssf`, §32.7)

For a relying party that **receives** AXIAM's CAEP/RISC events. `verifySet`
verifies one Security Event Token in the contract's order and refuses with a
`SetVerificationError` (an `AuthError`) carrying a `SetFailureReason`; `poll` calls
the stream's RFC 8936 endpoint and verifies what it returns.

```java
SsfReceiver receiver = new SsfReceiver(client, SsfReceiverConfig
        .builder(issuer, audience, SsfKeySource.jwksUri(issuer + "/oauth2/jwks"))
        .accessTokenProvider(() -> client.loginClientCredentials("ssf.manage", null, null).accessToken())
        .build());

// Push (RFC 8935): your endpoint receives the compact SET as the body.
try {
    SecurityEvent event = receiver.verifySet(body);
    if (SsfEventTypes.SESSION_REVOKED.equals(event.eventType())) { /* … */ }
    respond(202);
} catch (SetVerificationError e) {
    respond(400, SetErr.fromReason(e.failureReason()));   // {"err": "<RFC 8935 code>"}
}

// Poll (RFC 8936): acknowledge what you processed, refuse what failed.
List<String> ack = new ArrayList<>();
Map<String, SetErr> setErrs = new LinkedHashMap<>();
while (true) {
    SsfPollResult page = receiver.poll(streamId, new SsfPollOptions(null, true, ack, setErrs));
    ack = new ArrayList<>();
    setErrs = new LinkedHashMap<>();
    for (SecurityEvent e : page.events()) { process(e); ack.add(e.jti()); }
    for (RefusedSet r : page.refused()) {
        if (r.reason() == SetFailureReason.REPLAYED) ack.add(r.jti());   // accepted earlier (§34.2 P2)
        else setErrs.put(r.jti(), SetErr.fromReason(r.reason()));
    }
    // page.unjudged(): not recorded, neither ack nor refuse them — they are offered again.
    if (!page.moreAvailable()) break;
}
```

- The key comes only from the configured JWKS (`jwksUri`, or a `discoveryUrl` whose
  `issuer` must equal yours), fetched over this client's TLS policy without its
  session; `jwk`/`x5c` headers are never honoured. The key set is cached for five
  minutes (§34.2 P6 caps it at ten). An unknown `kid` costs one refetch, at most once
  a minute; a failed fetch counts too, so during a JWKS outage a SET within the minute
  after the failure makes no fetch. A JWKS fetch failure is a `NetworkError`, not a
  verdict on the SET.
- **An old or post-dated SET is refused** (contract 1.75): `iat` older than the replay window,
  or more than 300 s (`SsfReceiverConfig.MAX_IAT_AHEAD`) ahead, is `invalid_request`, and its
  `jti` is not recorded. The receiver's clock must be synchronized (`Builder.clock` injects one).
  A `jti` is recorded for the window plus 600 s, which is the duration your `ReplayStore` is now
  given. The default in-memory store **forgets on restart and is not shared** between instances, so
  a SET captured before a restart is accepted again within the window: in production, supply a
  persistent, shared `ReplayStore`.
- **A verified SET is recorded** in the replay store (default in-memory, pluggable
  via `ReplayStore`; window seven days, the floor — shorter is refused at
  configuration). Re-offered unacknowledged, it reads as `replayed`, so acknowledge
  what you processed — and acknowledge a SET refused as `replayed` too, since this
  receiver accepted it earlier (§34.2 P2). `poll` never acknowledges anything itself.
  The in-memory store is bounded by the window, not in count; a store that cannot
  answer throws, and that is no verdict: `verifySet` raises a `NetworkError`, and
  `poll` leaves the SET unjudged (in `unjudged()`, never in `events` or `refused`, so
  neither acknowledge nor refuse it) and emits the `TelemetryEvent.SsfUnjudged` event
  when it returns normally with any (§19.1).
- **`poll` never records a `jti` it does not return** (§34.2 P1). It checks the whole
  batch before recording any `jti`, so a JWKS or discovery failure raises having
  recorded nothing and the batch is offered again. A replay store that fails
  part-way returns the SETs already recorded and lists the rest in
  `SsfPollResult.unjudged()`, unrecorded.
- `SetFailureReason.pushErrorCode()` maps the SDK's reasons to RFC 8935 `err` codes:
  `malformed`, `invalid_type` and `replayed` answer `invalid_request`.
- `poll` is retried per §16 on transport errors, `5xx`, `408` and `429`, never on
  another `4xx`; it sends only the options you set (`SsfPollOptions.none()` sends
  `{}`). `pollAsync` is its `CompletableFuture` twin.

## Building from source

Requires JDK 21+. Maven itself comes from the wrapper, pinned in
`.mvn/wrapper/maven-wrapper.properties` (with a SHA-256 of the distribution);
CI and the release job use the same pin. A system Maven 3.9.x also builds the
project, but 3.10 cannot publish it — see [`RELEASING.md`](RELEASING.md).

```bash
./mvnw -B verify                 # build, test, javadoc/sources jars (SDK)
./mvnw -B -f bom/pom.xml verify  # the BOM is an independent reactor
```

gRPC stubs are generated at build time by `protobuf-maven-plugin` from the
vendored `proto/axiam/v1/*.proto` tree into `target/generated-sources`
(gitignored, never committed). `proto/` is synced from the
[AXIAM server repo](https://github.com/ilpanich/axiam); `buf` is not used by
this SDK.

## Status

Java SDK, extracted from the AXIAM monorepo into its own repository.

## Client quality-of-life (CONTRACT.md §16–§19)

### Retry policy (§16)

Read-only authorization checks — `checkAccess` (both overloads) and `batchCheck` — retry
transient failures under the contract's normative table: **3 attempts** (1 initial + 2
retries), 200 ms base, 5 s cap, **full jitter** (uniform over `[0, backoff]`), and
`Retry-After` honored as a **floor**.

This SDK's `Retry` was already conformant — it is the implementation whose parameters the
contract adopted, and of the five SDKs that had invented a policy it was the only one that
got jitter and `Retry-After` both right. D5 adds the disable switch and the §16.5 retry
event; the arithmetic is unchanged.

```java
// Turn it off if you own your own retry layer — you know your deadline, this SDK doesn't.
AxiamClient client = AxiamClient.builder(baseUrl, "acme").retryDisabled().build();
```

There is deliberately no builder method for the attempt cap, base delay or delay cap: §16.1
forbids raising them, and eleven SDKs agreeing on one table is the point.

### Deterministic shutdown (§18)

`close()` releases the client's local resources. It is idempotent — a concurrent double-close
does the work once — and any call afterwards throws `NetworkError` naming the cause rather
than silently reconnecting.

**`close()` does not log out.** It never reaches the network. The server-side session
deliberately outlives the client object — that is what lets a process restart and resume — so
a `close()` that logged out would silently end every user's session on each deploy. Call
`logout()` first if ending the session is what you want.

### Telemetry hooks (§19)

Wire metrics without this library depending on any metrics API:

```java
AxiamClient client = AxiamClient.builder(baseUrl, "acme")
    .telemetryHook(event -> {
        if (event instanceof TelemetryEvent.RequestEnd end) {
            histogram.record(end.duration().toMillis(), /* labels */);
        } else if (event instanceof TelemetryEvent.Retry retry) {
            counter.increment(/* labels */);
        }
    })
    .build();
```

- **A hook that throws cannot fail the operation that fired it.** Telemetry is not permitted
  to fail an authorization check.
- **No event payload can carry a token.** `TelemetryEvent` is a **sealed** hierarchy of
  records with fixed component lists — no code outside the SDK can add a variant, which is
  what makes that guarantee checkable rather than aspirational.
- **Path templates, not URLs**, so a metric label cannot become a cardinality bomb.

One `RequestStart`/`RequestEnd` pair is emitted **per attempt**, so you can count real wire
calls. See [`examples/telemetry-hook`](examples/telemetry-hook).

### Decision memo (§17) — opt-in, off by default

An optional TTL-bounded cache for `checkAccess` results. **Disabled by default**, because
§11.2 rule 6's ban on caching authorization decisions is still the default behaviour.

```java
AxiamClient client = AxiamClient.builder(baseUrl, "acme")
    .decisionMemoTtl(Duration.ofSeconds(5))
    .build();
```

**What you are accepting.** The staleness bound is the TTL, in *both* directions: a grant
revoked on the server can still read as allowed for up to the TTL, and a grant just added can
still read as denied for up to the TTL.

> **Reads-your-own-writes is not guaranteed.** An admin UI that grants a role and immediately
> re-checks is the case that breaks, and it breaks silently. If that is your workload, leave
> this off.

The TTL is clamped to `DecisionMemo.MAX_TTL` (5 s) rather than rejected. Allows and denies are
memoized identically — asymmetric caching would leak which outcome occurred through latency.
Failures are never memoized: caching a transport error as a deny would turn a blip into a
TTL-long outage. The memo is cleared on `login`, `verifyMfa`, `refresh` and `logout`, since
entries are keyed by subject rather than by session. It is thread-safe.

## Server behaviour to know (AXIAM 1.8.0 or later)

- **Strict revocation over gRPC** refuses what REST refuses, with `UNAUTHENTICATED`: a user's token
  whose session is over or cannot be read (it fails closed), and a user's token that names no
  session, such as one of the device grant.
- **`prompt` and `max_age=0`.** For a client registered to honour them, an authorization request
  can end in `login_required`. Do not retry it automatically, and never send `axiam_login_hop` or
  `axiam_consent_hop`.
- **OPAQUE and the password sign-in.** If you fall back from a failed OPAQUE exchange to a password
  sign-in, one mistyped password counts as **two** failed attempts.
- **Apple sign-in settings.** Setting or clearing `apple_team_id` / `apple_key_id` on a federation
  configuration needs `client_secret` in the same request, else `400`.
- **Lock reports.** While a report is open, a `users.update` that sets `status` to `Active` or
  `PendingVerification` answers `409`, as `users.unlock` does. After an unlock do not assume that
  the account is `Active`: read `account_status` of the answer.
