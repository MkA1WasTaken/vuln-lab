# CF-06: Reflected XSS in the Juice Shop search results

| | |
|---|---|
| **System** | Member app (`bkimminich/juice-shop`), internet-facing, sensitive data |
| **Category** | A03:2025 Injection — Cross-Site Scripting (CWE-79) |
| **Source** | Branch `fix/owasp-top3` in the Juice Shop clone (not yet committed) |
| **Date** | 2026-12-01 |
| **Status** | Reproduced, fixed in code, retested (before fails / after passes) |

## Finding

The search results page reflects the user's `q` query term back into the page. In
`frontend/src/app/search-result/search-result.component.ts` the term was wrapped in
`bypassSecurityTrustHtml`, which switches off Angular's built-in output encoding, and the
template rendered it with `[innerHTML]`:

```ts
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
```
```html
<span id="searchValue" [innerHTML]="searchValue"></span>
```

Angular normally HTML-encodes interpolated values; `bypassSecurityTrustHtml` tells it "this is
safe, inject it as raw HTML." Because `queryParam` is attacker-controlled, that is a reflected
XSS.

## Reproduce

Open `/#/search?q=<iframe src="javascript:alert(\`xss\`)">` (Juice Shop's own payload for this
challenge). The markup is injected into `#searchValue` and executes in the victim's browser.

Captured against the vulnerable component (`evidence/owasp-top3/2-xss-secure-tests-on-vuln.txt`):
with the component reverted but the secure tests in place, both XSS tests **fail** (28 of 30
pass), confirming the vulnerable code trusts the query as HTML:

```
× keeps the search query as a plain string and does not trust it as HTML (reflected XSS fix)
× renders the search term as encoded text, not live markup (reflected XSS fix)
```

## Risk

Script execution in a victim's session on an internet-facing app with personal and payment data:
session/token theft, actions on the victim's behalf, credential capture. Delivered by a crafted
link, so it needs only that the victim click.

## Change

`search-result.component.ts` — keep the term as a plain string and let Angular encode it:

```diff
-  public searchValue?: SafeHtml
+  public searchValue?: string
   ...
-  this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
+  // Output encoding: keep the search term as a plain string and let the template
+  // render it via text interpolation, which Angular HTML-encodes. bypassSecurityTrustHtml
+  // would disable that encoding and allow XSS.
+  this.searchValue = queryParam
```

`search-result.component.html` — bind as auto-encoded text, not raw HTML:

```diff
-<span id="searchValue" [innerHTML]="searchValue"></span>
+<span id="searchValue">{{ searchValue }}</span>
```

Now `<iframe ...>` in the query is shown as the literal text of the search term, not parsed as
markup. (The unused `SafeHtml` import was removed.)

## Evidence (after)

`evidence/owasp-top3/3-after-frontend.txt` — the component spec, 30/30 pass, including:

```
✓ keeps the search query as a plain string and does not trust it as HTML (reflected XSS fix)
✓ renders the search term as encoded text, not live markup (reflected XSS fix)
```

The second test sets the search value to `<img src=x onerror="alert(1)">`, renders the
component, and asserts the `#searchValue` span contains **no** injected `<img>` element and shows
the payload as literal text.

**Reproduce the tests:**
```bash
# from the juice-shop clone, on branch fix/owasp-top3
cd frontend
node_modules/.bin/ng test --watch=false --include='src/app/search-result/search-result.component.spec.ts'
```

## Scope

The same component also wraps product **descriptions** in `bypassSecurityTrustHtml`
(`search-result.component.ts:113`), a separate stored-XSS vector left untouched here to keep this
change to one flaw. It is a candidate for the same treatment and should be tracked as its own
finding.
