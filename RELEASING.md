# Releasing this SDK

Publishing is triggered by pushing a `vX.Y.Z` tag. This document covers the
part that is not in the workflow file: what has to be true of this
repository's settings, and on what clock.

## Why this SDK is the awkward one

Nine of the eleven AXIAM SDKs publish with no long-lived registry credential —
Trusted Publishing (OIDC) on crates.io, npm, PyPI and nuget.org, a webhook on
Packagist, and a plain git tag for Go, Swift, C and C++. **Maven Central is the
exception.** The Central Publisher Portal authenticates a deployment with a
user token: a username/password pair, base64-encoded, sent as a bearer. There
is no OIDC exchange and no per-repository scoping.

The two OIDC surfaces Central *does* have are easy to mistake for one. Account
sign-in can use GitHub OIDC, and Sigstore signature validation (available on
the Portal since 2025-01) uses the workflow's OIDC identity to sign. Neither
authorises an upload. The full research is in the AXIAM server repository:
[`claude_dev/maven-central-publishing-decision.md`](https://github.com/ilpanich/axiam/blob/main/claude_dev/maven-central-publishing-decision.md).

So the credential stays, and what follows is what bounds it.

## Repository settings the workflow cannot express

The publish job declares `environment: maven-central`. That is only half the
control; the other half is configured on the environment itself, in this
repository's settings:

1. **The secrets are environment secrets, not repository secrets.**
   `CENTRAL_TOKEN_USERNAME`, `CENTRAL_TOKEN_PASSWORD`, `GPG_PRIVATE_KEY` and
   `GPG_PASSPHRASE` must belong to the `maven-central` environment. A
   repository secret is readable by any job in any workflow that asks for it;
   an environment secret is readable only by a job that names the environment,
   and naming it triggers the two rules below.
2. **Required reviewers: at least one.** A publish then waits for a human, so
   pushing a tag stops being the last irreversible step.
3. **Deployment tag rule: `v*` only.** With the `verify-tag-on-main` gate in
   the workflow, a run that is not a release tag cut from `main` cannot reach
   the credential at all.

## The Maven version is pinned, and why

Every workflow runs `./mvnw`, never the runner image's `mvn`. The wrapper pins
Maven 3.9.16 in `.mvn/wrapper/maven-wrapper.properties`, together with the
distribution's SHA-256, so a runner-image update cannot change the release
toolchain under a tag.

That is not hypothetical. The first `v1.0.0` publish ran on an image that had
moved to Maven 3.10.0 (Resolver 2.x), and Central refused the deployment:

```
Bundle has content that does NOT have a .pom file: io/github/ilpanich/axiam-sdk
```

`central-publishing-maven-plugin` stages the artifacts by installing them into
`target/central-staging`. Under Maven 3.9 that install writes
`<groupId>/<artifactId>/maven-metadata-central-staging.xml`, and the plugin
deletes that one file before zipping. Under Maven 3.10 the file is named
`maven-metadata-local.xml`. Plugin 0.11.0 (the latest release) does not know
that name, so the file is uploaded at the artifact level, where Central accepts
nothing but version directories. The jar and the BOM fail the same way. Every
`verify` job is green under either Maven: only `deploy` stages a bundle, and
only a tag deploys.

### The bundle layout gate

The `central-bundle-gate` PR job closes that gap. It runs
`scripts/central-bundle-gate.sh`, which builds the real bundle with `deploy`
and asserts that every entry sits under `<groupId>/<artifactId>/<version>/` and
that the `.pom` is there. It does this for the jar and for the BOM. The upload
cannot happen, for two independent reasons: the plugin is pointed at a closed
local port (`-DcentralBaseUrl`), and Maven runs with a throwaway `settings.xml`
whose `central` credentials are not a token. The script fails unless the build
got as far as the upload and the override took effect.

Run the same check locally before raising the Maven pin, or before bumping
`central-publishing-maven-plugin`:

```sh
scripts/central-bundle-gate.sh pom.xml
scripts/central-bundle-gate.sh bom/pom.xml
```

The property is `centralBaseUrl`. The plugin ignores `central.baseUrl`, and
then uploads to the real Portal with whatever `central` credentials it finds.
The POM sets `autoPublish`, so with real credentials that is a release. Use the
script rather than a hand-typed `deploy`.

`.github/dependabot.yml` ignores `org.apache.maven:apache-maven` from 3.10.0
on, so Dependabot proposes only 3.9.x patch releases of the pin. Lift that
ignore in the same pull request that raises the pin, once the gate passes.

## Rotation

A credential that cannot be scoped or given an expiry is replaced on a clock
instead.

| Secret | Cadence | Notes |
|---|---|---|
| Portal user token | **Quarterly**, and immediately on suspected exposure or a maintainer change | Generate a replacement at `central.sonatype.com/usertoken`; generating one revokes the old. Failure mode is loud — the next publish 401s. |
| GPG signing key | On its own schedule, not this one | A new key has to reach the keyservers Central checks before it is useful; rotating it in a hurry breaks releases rather than securing them. |

| Last rotated | By |
|---|---|
| _(record each rotation here)_ | |

## Verifying a published artifact

Two independent statements of origin ship with every release, and neither can
be produced by the Portal token that performed the upload. Both are signed with
the release workflow's OIDC identity: `sdk-ci-java.yml` run for the release tag
`refs/tags/v<version>`. Verify against exactly that identity. A policy that
matches the repository by prefix also accepts a run of any other workflow, or of
this one from a branch or pull request, and is not a release check.

**1. The GitHub build-provenance attestation**, held by GitHub:

```sh
gh attestation verify axiam-sdk-<version>.jar --repo ilpanich/axiam-java-sdk \
  --signer-workflow ilpanich/axiam-java-sdk/.github/workflows/sdk-ci-java.yml \
  --source-ref refs/tags/v<version>
```

**2. The Sigstore bundle**, served by Maven Central itself. Every published
file — the jar, the sources jar, the javadoc jar, both POMs — has a
`.sigstore.json` next to its `.asc`:

```sh
curl -sO https://repo1.maven.org/maven2/io/github/ilpanich/axiam-sdk/<version>/axiam-sdk-<version>.jar
curl -sO https://repo1.maven.org/maven2/io/github/ilpanich/axiam-sdk/<version>/axiam-sdk-<version>.jar.sigstore.json

cosign verify-blob \
  --bundle axiam-sdk-<version>.jar.sigstore.json \
  --certificate-identity 'https://github.com/ilpanich/axiam-java-sdk/.github/workflows/sdk-ci-java.yml@refs/tags/v<version>' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  axiam-sdk-<version>.jar
```

The two differ in where they live, which is the point of having both: the
attestation is a GitHub API call away and disappears if you only ever talk to
Maven Central; the bundle travels with the artifact in the repository a
consumer already fetches from.

### What the Sigstore bundle costs, and what it needs

Nothing, and nothing. Fulcio (the certificate authority) and Rekor (the
transparency log) are the Sigstore **public good instance**, free to use and
requiring no account, no registration and no stored key: the signing
certificate is issued against the workflow's GitHub OIDC claim and expires ten
minutes later. There is no third credential to rotate — the rotation table
above stays at two rows.

The only thing it needs from the repository is `id-token: write` on the jobs
that sign, which the publish job already had for the attestation.

### How it is wired

- `pom.xml` and `bom/pom.xml`: `dev.sigstore:sigstore-maven-plugin`, bound to
  `verify`, skipped unless `-Dsigstore.skip=false` — the same shape as
  `gpg.skip`, and for the same reason. A keyless signature means nothing
  without a workflow identity behind it, so a laptop build never attempts one.
- `.mvn/maven.config` suppresses `.md5`/`.sha1` files for `.asc` and
  `.sigstore.json`, which Central does not want in a deployment bundle. Maven
  3.9.2+ already behaves this way; the file makes it true on any Maven.
- The publish job passes `-Dsigstore.skip=false` to both `deploy`
  invocations. The `.sigstore.json` files are attached project artifacts, so
  `central-publishing-maven-plugin` carries them into the bundle with no
  further configuration.

### The gate that replaced the throwaway-version run

This change lands on the release path, where a mistake is invisible until the
next tag. The `verify-sigstore` PR job does **not** exercise the keyless half:
pull-request jobs hold no `id-token` permission and never sign keyless, because
a certificate for `sdk-ci-java.yml@refs/pull/<N>/merge` over a jar built from the
PR's own `pom.xml` would otherwise be a bundle that a prefix-matching consumer
policy accepts as a release. The job builds with `-Dsigstore.skip=true`, signs
with an ephemeral PGP key and asserts every publishable file has a `.asc`. The
first real keyless signing is the tag-triggered `publish` job, so check the first
run of a new tag's `publish` job, and the bundle it produces, with the commands
above.

If the Portal ever starts *rejecting* rather than warning on an invalid
Sigstore signature — Sonatype has said it intends to — a bad bundle will only
be caught at the tag, since no pull-request job signs keyless any more. Treat the
first release after any Sigstore plugin or toolchain change as a dry run.
