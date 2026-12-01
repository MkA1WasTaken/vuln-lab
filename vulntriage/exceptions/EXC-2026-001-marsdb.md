# EXC-2026-001: marsdb command injection (no fix available)

| | |
|---|---|
| **Status** | Proposed. In force once the workaround is deployed and the risk owner has signed below |
| **Finding** | GHSA-5mrr-rgp6-x4gr, `marsdb` 0.6.11, Critical |
| **System** | Member app (`bkimminich/juice-shop`), internet-facing, sensitive data |
| **vulntriage** | Fix #18 "No fix yet: marsdb", P2 (Critical, capped at P2: no evidence of exploitation) |
| **Raised** | 2026-12-01 |
| **Review by** | 2027-01-01 (one month, because the finding is Critical) |

## The vulnerability

`marsdb` passes the selector in a `$where` query to JavaScript's `Function` constructor without
checking it. Anyone who controls part of a `$where` string can run code on the server.

## Why there is no fix

All versions are affected. `marsdb` has not been maintained since 2017 and the advisory lists no
patched version, so there is nothing to upgrade to. The app keeps product reviews and orders in it
(`data/mongodb.ts`).

## Where we are exposed

Three places build `$where` queries:

| Code | Input | Exposed? |
|---|---|---|
| `routes/trackOrder.ts:18` | order id from the URL, pasted into the string | **Yes**: characters are only stripped when a challenge setting is off |
| `routes/showProductReviews.ts:36` | product id from the URL | **Yes**: only converted to a number when a challenge setting is off |
| `routes/chat.ts:150` | product id, always converted with `Number()` | No |

## Workaround

Stop using `$where`. A plain field match does the same lookup and never reaches the `Function`
constructor:

```ts
// routes/trackOrder.ts:18
db.ordersCollection.find({ orderId: String(id) })

// routes/showProductReviews.ts:36
db.reviewsCollection.find({ product: Number(id) })

// routes/chat.ts:150 (not exposed, changed for consistency)
db.reviewsCollection.find({ product: productId })
```

**Verify:**
- `grep -rn '\$where' routes lib data` finds nothing outside `data/static/codefixes`.
- `GET /rest/track-order/<id>` and `GET /rest/products/<id>/reviews` return the same results as before.
- A request with a `$where` payload in the id (e.g. `'||sleep(2000)||'`) returns at once with no results.

## Residual risk

The vulnerable code still ships in the image. If a later change adds a `$where` query built from
input, the hole reopens. Semgrep's `p/javascript` rules do not catch `marsdb` `$where` use, so a
check in code review or a custom Semgrep rule is needed to stop that.

## Plan to remove the exception

Move reviews and orders out of `marsdb` into the SQLite database the app already uses through
Sequelize. Owner: app team. Target: before the review date.

## Risk acceptance

| | |
|---|---|
| **Accepted by** | Member app system owner: *name* |
| **Reviewed by** | Security lead: *name* |
| **Signed** | *date* |
| **Owner of the workaround** | app team |

The risk owner is the person accountable for the Member app's risk, not the team doing the fix.

## Review triggers

Review on 2027-01-01, or earlier if any of these happens:

- A patched `marsdb` is released, or the move away from it is done (close the exception).
- Any new `$where` query appears in `routes/`, `lib/` or `data/`.
- The advisory is reported as exploited (KEV, or EPSS of 0.1 or more).
