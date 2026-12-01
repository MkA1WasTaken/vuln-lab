# Message 1 — asking the app team to fix a finding

Context: a short, specific request to the owning team for one overdue finding. Friendly, concrete,
gives them what they need to act, and states the deadline and why it matters — without alarm.

---

**To:** App team · **Subject:** Fix needed: vulnerable `lodash` in the member app (P1, overdue)

Hi team,

Our scans flagged a P1 that's now past its deadline, and I'd like to get it into this sprint.

**What:** The member app ships a very old `lodash` (2.4.2) bundled inside `sanitize-html`. It has
known high-severity CVEs (prototype pollution / ReDoS), and it's in an internet-facing service that
handles member data — that combination is why it's P1.

**Where:** `sanitize-html` → its bundled `node_modules/lodash`. Register ref `APP-03`.

**Fix:** Upgrade `sanitize-html` to 2.18.0 or later, which pulls a current `lodash` (4.17.21+). One
dependency bump; no API change expected. `npm ls lodash` afterwards should show only 4.17.x.

**Why now:** It was due 2026-10-08, so it's overdue. EPSS puts it among the more likely-to-be-
exploited items we have open.

**Effort:** Looks small — a version bump plus a test run. If it turns out to cascade (peer-dep
conflicts), tell me and we'll size it together.

Could you pick this up this sprint? Happy to pair on it or walk through the scan output. Thanks!

— Security
