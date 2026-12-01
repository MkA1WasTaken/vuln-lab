# CF-05: SQL injection in the Juice Shop login

| | |
|---|---|
| **System** | Member app (`bkimminich/juice-shop`), internet-facing, sensitive data |
| **Category** | A03:2025 Injection (CWE-89) |
| **Source** | Branch `fix/owasp-top3` in the Juice Shop clone (not yet committed) |
| **Date** | 2026-12-01 |
| **Status** | Reproduced, fixed in code, retested (before fails / after passes) |

## Finding

`routes/login.ts` built the authentication query by string-concatenating the request body
straight into SQL:

```ts
models.sequelize.query(
  `SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`,
  { model: UserModel, plain: true })
```

An attacker controls `email`, so they control the SQL. The app returns the first matching row
(`plain: true`) and logs that user in.

## Reproduce

`POST /rest/user/login` with `{"email": "' OR 1=1--", "password": "anything"}`. The query becomes
`... WHERE email = '' OR 1=1--' AND password = ...`, which matches every user; the first row
(admin) is returned and a valid session token is issued. No password needed. Variants with
`admin@juice-sh.op'--` or a `UNION SELECT` log in as a chosen or forged account.

Captured before the fix (`evidence/owasp-top3/1-before-backend.txt`), the security test that
asserts the injection is rejected **fails**:

```
✖ rejects the classic " ' OR 1=1--" email injection instead of logging in
```

## Risk

Full authentication bypass as any user, including admin, on an internet-facing app holding
personal and payment data. This is the single most serious flaw of the three. vulntriage ranks
injection as A03:2025; combined with the exposure it is a P1-class issue.

## Change (`routes/login.ts`)

```diff
-models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`, { model: UserModel, plain: true })
+models.sequelize.query('SELECT * FROM Users WHERE email = :email AND password = :password AND deletedAt IS NULL',
+  {
+    replacements: {
+      email: req.body.email || '',
+      password: security.hash(req.body.password || '')
+    },
+    model: UserModel,
+    plain: true
+  })
```

The query text is now fixed. `email` and `password` are passed as **bound replacements**, so
Sequelize sends them as parameters; the database treats them as data, never as SQL. An email of
`' OR 1=1--` is looked up literally, matches no user, and the login fails.

## Evidence (after)

`evidence/owasp-top3/3-after-backend.txt` — `test/api/securityTop3.test.ts`, 6/6 pass:

```
✔ rejects the classic " ' OR 1=1--" email injection instead of logging in
✔ rejects an "admin'--" comment injection
✔ still logs a legitimate user in with correct credentials
✔ rejects wrong password for a real account
```

Project's own suite, `evidence/owasp-top3/5-after-login.txt` — `test/api/login.test.ts`, 18/18:
all legitimate logins (admin, support, 2FA, OAuth user, etc.) still pass. The five existing
tests that asserted the injection **succeeds** were updated to assert it is now **rejected**
(401, no token) — they document the fix rather than the exploit.

`npx tsc --noEmit` passes.

**Reproduce the tests:**
```bash
# from the juice-shop clone, on branch fix/owasp-top3
node --import ./test/api/helpers/test-env.mjs --import tsx --test test/api/securityTop3.test.ts
node --import ./test/api/helpers/test-env.mjs --import tsx --test test/api/login.test.ts
```

## Note

This intentionally closes Juice Shop's `loginAdminChallenge` / `loginBenderChallenge` /
`loginJimChallenge`, which exist to teach this exact flaw. That is the point: the training
vulnerability is now fixed.
