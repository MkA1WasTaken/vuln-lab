# CF-07: Reading another user's basket (IDOR)

| | |
|---|---|
| **System** | Member app (`bkimminich/juice-shop`), internet-facing, sensitive data |
| **Category** | A01:2025 Broken Access Control — IDOR (CWE-639) |
| **Source** | Branch `fix/owasp-top3` in the Juice Shop clone (not yet committed) |
| **Date** | 2026-12-01 |
| **Status** | Reproduced, fixed in code, retested (before fails / after passes) |

## Finding

`GET /rest/basket/:id` (`routes/basket.ts`, `retrieveBasket`) is behind authentication, but it
returned whatever basket id was in the URL **without checking that the basket belongs to the
caller**:

```ts
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [...] })
...
res.json(utils.queryResultToJson(basket))
```

Any logged-in user could read any other user's basket (its products and quantities) by changing
the id.

## Reproduce

Baskets are seeded one per user (`basket N → UserId N`): admin owns basket 1, jim owns basket 2,
bender owns basket 3. Logged in as bender, request `GET /rest/basket/2` → you receive jim's
basket. Logged in as jim, request `GET /rest/basket/1` → admin's basket.

Captured before the fix (`evidence/owasp-top3/1-before-backend.txt`), the security test that
asserts cross-user access is denied **fails**:

```
✖ does not let one user read another user's basket by id
```

The project's own suite even codified this: a test literally named *"GET existing basket of
another user"* asserted a `200`.

## Risk

Horizontal privilege escalation / data exposure: one authenticated user reads other users'
shopping data. On an app holding personal and payment data this is a direct confidentiality
breach, and the pattern (trusting an id from the URL) usually repeats on other endpoints.

## Change (`routes/basket.ts`)

```diff
 const id = req.params.id
-const basket = await BasketModel.findOne({ where: { id }, include: [...] })
-/* jshint eqeqeq:false */
-challengeUtils.solveIf(challenges.basketAccessChallenge, () => { ... user?.bid != parseInt(id, 10) })
+// Access control: a user may only read their own basket. The basket id is
+// bound to the server-side session at login (bid); the JWT payload is not
+// trusted for this. Any other (or unknown) basket id is refused.
+const authenticatedUser = security.authenticatedUsers.from(req)
+if (!authenticatedUser?.bid || `${authenticatedUser.bid}` !== `${id}`) {
+  res.status(401).send(res.__('Access to this basket is forbidden.'))
+  return
+}
+const basket = await BasketModel.findOne({ where: { id }, include: [...] })
```

The ownership check uses `authenticatedUsers.from(req).bid` — the basket id bound to the
**server-side session** when the user logged in — not the id or claims in the (spoofable) JWT. A
request for any id other than the caller's own basket is refused with 401. The dead
`basketAccessChallenge` detection block (which only fired on cross-user access) and its now-unused
imports were removed.

## Evidence (after)

`evidence/owasp-top3/3-after-backend.txt` — `test/api/securityTop3.test.ts`, 6/6 pass:

```
✔ does not let one user read another user's basket by id
✔ still lets a user read their own basket
```

Project's own suite, `evidence/owasp-top3/5-after-basket.txt` — `test/api/basket.test.ts`, 27/27
pass. Four existing tests that relied on the IDOR were updated to the secure behaviour:
- *"GET another user's basket is refused (IDOR fixed)"* — now expects 401.
- A user reading a non-owned / non-existing id — now 401.
- A user reading their **own** basket (id 2 for jim) — still 200 with products.
- A forged token with no server-side session — refused (the check needs an established session).

`npx tsc --noEmit` passes.

**Reproduce the tests:**
```bash
# from the juice-shop clone, on branch fix/owasp-top3
node --import ./test/api/helpers/test-env.mjs --import tsx --test test/api/securityTop3.test.ts
node --import ./test/api/helpers/test-env.mjs --import tsx --test test/api/basket.test.ts
```
