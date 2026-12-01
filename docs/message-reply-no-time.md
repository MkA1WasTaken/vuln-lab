# Message 2 — replying when the team says they have no time this sprint

Context: the app team replied that they're full this sprint and can't take it. A good reply doesn't
just insist — it acknowledges the constraint, re-states the risk plainly, offers options that lower
the cost, and lands on a concrete next step with a dated commitment. It keeps the decision with the
system owner where it belongs.

---

> *Their reply:* "We hear you, but we're fully committed this sprint — no capacity to pick this up
> until next one at the earliest."

---

**Subject:** Re: Fix needed: vulnerable `lodash` in the member app

Thanks for the quick reply, and I get it — I don't want to blow up your sprint over this.

Let me separate the urgency from the effort so we can find the smallest thing that works:

- **The risk is real but not "drop everything":** it's a P1 because of exposure + a known CVE, not
  because we've seen it exploited here. So I'm not asking you to hotfix today — I'm asking us not to
  let it drift indefinitely.
- **Three ways to make it cheap:**
  1. I raise the `sanitize-html` bump as a PR myself; you just review and merge. That's ~15 min of
     your time, not a story.
  2. If even that doesn't fit, we commit it to the **top of next sprint** with a date, and I log a
     short, time-boxed exception (owner sign-off + review date) so it's a tracked decision, not a
     silent miss.
  3. If you think the upgrade is riskier than it looks (peer deps), tell me and we'll size it
     properly rather than guess.

My ask: can we agree on **option 1 (I open the PR) or option 2 (dated commitment + exception)** by
end of week? Either is fine — I just need the risk owner to consciously choose, because "overdue
with no plan" is the one state I can't leave it in.

If option 2, who's the right person to sign the exception? I'll draft it so it's one click for you.

Thanks for working this with me.

— Security
