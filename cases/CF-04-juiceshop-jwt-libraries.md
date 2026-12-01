# CF-04: Member app JWT libraries (express-jwt, jsonwebtoken, jws)

| | |
|---|---|
| **System** | Member app (`bkimminich/juice-shop`), internet-facing, sensitive data |
| **vulntriage fix** | #4 "Replace old JWT libraries", **P1**, due 7 days |
| **Owner** | app team |
| **Change** | Branch `fix/jwt-libraries` in the Juice Shop source clone (not yet committed) |
| **Date** | 2026-12-01 |
| **Status** | Fixed; unit + API tests pass; deployed image verified end to end. Not yet committed or merged |

> This is the upgrade that broke the app. It took three library major-version jumps, a code
> change, a moved secret, and rewritten tests. The other case files (CF-01..03) were clean
> upgrades; this one documents the breakage and how it was resolved.

## Finding

`lib/insecurity.ts` signs and verifies the app's JSON Web Tokens using three libraries pinned at
2015-era versions. Trivy reported **18 findings** across them and the two packages they drag in:

| Package | Installed | Notable CVEs |
|---|---|---|
| jsonwebtoken | 0.4.0 (and 0.1.0 via express-jwt) | CVE-2015-9235 (Critical), CVE-2022-23539/23540/23541 |
| express-jwt | 0.1.3 | CVE-2020-15084 (High, authorization bypass) |
| jws | 0.2.6 | CVE-2016-1000223, CVE-2025-65945 (High) |
| moment | 2.0.0 (bundled in express-jwt) | CVE-2022-24785, CVE-2016-4055 |
| base64url | 0.0.6 (via jws) | GHSA-rvg8-pwq2-xj7q |

These are one fix: the dependency chain is `express-jwt 0.1.3 -> jsonwebtoken 0.1.0 -> jws 0.2 ->
base64url`, with `moment` bundled inside `express-jwt`. Upgrading the two top-level libraries
(`express-jwt`, `jsonwebtoken`) pulls current `jws`, `base64url` and `moment` underneath.

## Risk

The fix is P1 on CVE-2016-4055 (EPSS 0.10, raised by the internet-facing system with sensitive
data). The more serious issue is the **class** of flaw: these CVEs are JWT verification bypasses.
Old `jsonwebtoken` accepts a token whose header says `alg: none`, and accepts an HS256 token
whose "secret" is the RSA public key the app itself publishes — both let an attacker mint a token
for any account without the private key. Juice Shop ships these as its `jwtUnsignedChallenge` and
`jwtForgedChallenge`, so the app's own tests encode the attacks and expect them to succeed.

A real deployment must have the opposite: these forgeries must be **rejected**. That is the
behaviour change this fix is really about, with the CVE count as the trigger.

## Change

Three library upgrades, one code change, one secret relocation. All in the Juice Shop source.

**1. Dependencies** (`package.json`):

```diff
-"express-jwt": "0.1.3",
+"express-jwt": "8.5.1",
-"jsonwebtoken": "0.4.0",
+"jsonwebtoken": "9.0.3",
+"jws": "4.0.1",
-"@types/express-jwt": "^6.0.4",
-"@types/jsonwebtoken": "^8.5.9",
+"@types/jsonwebtoken": "^9.0.10",
```

`@types/express-jwt` was removed because express-jwt 8 ships its own types. `jws` is now declared
directly (the app imports it), rather than relied on transitively.

**2. Code** (`lib/insecurity.ts`) — driven by the changelogs:

```diff
-import expressJwt from 'express-jwt'
+import { expressjwt } from 'express-jwt'
 ...
-export const isAuthorized = () => expressJwt(({ secret: publicKey }) as any)
-export const denyAll = () => expressJwt({ secret: '' + Math.random() } as any)
+export const isAuthorized = () => expressjwt({ secret: publicKey, algorithms: ['RS256'] })
+export const denyAll = () => expressjwt({ secret: '' + Math.random(), algorithms: ['HS256'] })
 ...
-export const verify = (token) => token ? jws.verify(token, publicKey) : false
+export const verify = (token: string) => {
+  if (!token) return false
+  try { return jws.verify(token, 'RS256', publicKey) } catch { return false }
+}
```

Why each, from the changelogs:
- **express-jwt v6 -> v7** ([README migration](https://github.com/auth0/express-jwt#migration-from-v6)):
  the middleware became a **named** export `expressjwt`, and `algorithms` is now **required** so a
  token can no longer choose its own algorithm (the downgrade-attack defence).
- **jws 3.0.0** (CHANGELOG, "BREAKING"): `jws.verify` now **requires an algorithm argument** and
  ignores the token's own `alg`. Malformed input throws instead of returning `false`, so the call
  is wrapped in try/catch.
- **jsonwebtoken 9.0.0** (migration notes): `verify()` no longer accepts unsigned tokens by
  default, and **RSA keys must be ≥ 2048 bits**. This is what surfaced the next item.

**3. Signing key moved out of the source** (`lib/insecurity.ts`, `.gitignore`, `.dockerignore`):

The private key was a **1024-bit RSA key hard-coded in the source** (and `encryptionkeys/jwt.pub`
was its public half). jsonwebtoken 9 rejects keys under 2048 bits, which broke signing outright.
Rather than hard-code a bigger key, the key now loads from a file outside the repo and outside
every folder the app serves:

```ts
const privateKey = fs ? fs.readFileSync(process.env.JWT_PRIVATE_KEY_FILE ?? 'secrets/jwt.key', 'utf8') : ...
```

A fresh **3072-bit** key pair was generated; `secrets/` is git-ignored and docker-ignored, and the
key is mounted at runtime. This also removes the hard-coded-secret finding that Semgrep's
`hardcoded-jwt-secret` rule flags on this same file (triage fix #19).

## Evidence

Tests were run at each stage from the Juice Shop clone (`node --test`, the project's own suites).

| Stage | Unit tests | API tests |
|---|---|---|
| **Before** (baseline, old libraries) | 98 pass / 0 fail | 66 pass / 0 fail |
| **Upgrade only**, no code change | 80 pass / **18 fail** | **0 pass / all fail** (`express_jwt.default is not a function`; `secretOrPrivateKey has a minimum key size of 2048 bits`) |
| **After** (upgrade + code + key + tests) | **98 pass / 0 fail** | **66 pass / 0 fail** |
| TypeScript `tsc --noEmit` | — | exit 0 |

The middle row is the breakage, captured deliberately: a bare `npm install` of the new versions
takes the whole app down (named-export change and the key-size rule), which is why the upgrade
needed code changes, not just a version bump.

**Security regression tests.** The four JWT-forgery unit tests previously asserted the attack
*succeeds* (they are Juice Shop challenges). They were rewritten to assert the forgery is now
*rejected*, and the HMAC-with-public-key test was changed to forge against the server's current
public key rather than a key baked into the test. To prove these tests are meaningful, they were
run once against the **old** libraries:

```
regression on OLD libs:  tests 6  pass 2  fail 4
```

The four rewritten tests fail on the old libraries and pass on the new ones, so they verify the
fix rather than merely passing.

**Deployed image.** Built `juice-shop:jwt-fix` (`docker build`, exit 0, 530 MB) and ran it with
the key mounted:

```
app up:                         HTTP 200
real login -> token issued:     yes
GET /rest/basket/1 WITH token:  HTTP 200
GET /rest/basket/1 NO token:    HTTP 401
```

Login (jsonwebtoken 9 signing, RS256, 3072-bit key), an authorized route (express-jwt 8), and
rejection of an unauthenticated request all work against the real container.

**Deployment note, found by the test.** With the key removed from the source, the container first
crashed on startup:

```
Error: ENOENT: ... open 'secrets/jwt.key'      # key not provided
Error: EACCES: permission denied ...            # key not readable by the image's non-root user (uid 65532)
```

Both are expected consequences of not baking the secret into the image. The run command must
mount a key the container user can read:

```bash
docker run -p 3000:3000 -v /path/to/jwt.key:/juice-shop/secrets/jwt.key:ro juice-shop:jwt-fix
```

In production this is a Docker/Kubernetes secret with ownership set for uid 65532, or
`JWT_PRIVATE_KEY_FILE` pointed at wherever the platform mounts it. **This is a deployment
prerequisite, not optional** — it must be in the runbook before this image ships.

## Follow-up

- The new key pair means every **existing issued token becomes invalid** on deploy: users are
  logged out and must sign in again. Schedule accordingly.
- Commit the source change with `secrets/` excluded; confirm the gitleaks hook passes (the old
  key is no longer in the working tree, but it remains in the app's git history upstream).
- `routes/passkey.ts`, `routes/verify.ts` and `routes/authenticatedUsers.ts` also import these
  libraries; their API tests pass, but review them when merging upstream changes.
