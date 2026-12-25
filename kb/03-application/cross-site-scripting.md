# Cross-Site Scripting (XSS)

## What
Cross-site scripting is running attacker-controlled JavaScript in another user's browser under your site's origin, because untrusted data was treated as markup or code. The variants differ by where the data enters: **reflected** (from the request), **stored** (from the database or a file) and **DOM-based** (client code moves data from a source such as `location.hash` into a dangerous sink such as `innerHTML`). This file covers prevention in depth; the wider browser security model is in `kb/03-application/browser-client-side.md`.

## Why it matters
- The script acts as the victim: it can read page data, send authenticated requests, change account settings and show a fake login form. `HttpOnly` cookies stop token theft, not actions made from the page.
- Stored XSS in an admin or support view turns one anonymous message into privileged access.
- XSS defeats CSRF tokens and most other same-origin protections, because the script reads whatever the page can read.

## Attacks
*How attackers abuse XSS, for authorized testing only. Each item lists the defense.*

| Attack | How it works | Defense |
|--------|--------------|---------|
| Reflected XSS | A crafted link puts input into the response without encoding | Encode for the output context; strict CSP |
| Stored XSS | A comment, name, ticket or uploaded SVG is saved and rendered to others | Encode on output, sanitize rich text, serve uploads from a separate origin |
| DOM-based XSS | JavaScript passes a URL, `postMessage` or storage value into an HTML, code or URL sink | Safe sinks (`textContent`), Trusted Types |
| Framework escape hatches | `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust*`, `\|safe` skip auto-escaping | Ban by lint rule; allow only after sanitizing |
| Dangerous URLs | `javascript:` in a user-supplied link target | Allowlist `https:`, `http:` and `mailto:` schemes |
| Mutation XSS | The browser re-parses "clean" HTML into something else | A maintained sanitizer; do not edit its output afterwards |
| CSP bypass | A broad host allowlist permits a script host that serves attacker-usable code | Nonce- or hash-based policy instead of host lists |
| Blind XSS | The payload fires later, inside a back-office tool or log viewer | Apply the same encoding rules to internal tools |

## Defenses
### 1. Encode for the exact context
Let the template engine escape by default and keep untrusted data out of places it cannot make safe.

| Context | Do |
|---------|----|
| HTML body | HTML entity encoding (framework default) |
| Attribute value | Quote the attribute, then attribute-encode |
| JavaScript data | Put JSON in a `data-` attribute or `<script type="application/json">` with `<` escaped, then parse it |
| URL parameter | Percent-encode the value, then attribute-encode the whole URL |
| Full URL in `href` or `src` | Validate the scheme first, then encode |
| CSS | Only as a property value, set through the DOM API |
| Event handler, tag name, raw script or comment | Never place untrusted data here |

Encoding belongs at output. Encoding at input corrupts data and guesses the context wrongly.

### 2. Use safe sinks
```js
el.textContent = userName;                    // text, never parsed as HTML
el.setAttribute("title", userName);           // only for attributes that are not URLs or handlers
link.href = safeUrl(input);                   // parsed and scheme-checked

function safeUrl(value) {
  const u = new URL(value, location.origin);
  if (!["https:", "http:", "mailto:"].includes(u.protocol)) throw new Error("blocked scheme");
  return u.href;
}
```

### 3. Sanitize only when HTML is a requirement
Use a maintained library such as DOMPurify with a narrow allowlist, sanitize as close to rendering as possible, and patch it quickly: bypasses are found regularly. Prefer a restricted format (Markdown without raw HTML) when you can.

### 4. Enforce Trusted Types
Trusted Types make the browser reject plain strings at DOM injection sinks, so only values made by a reviewed policy get through. All major browser engines support it as of early 2026. Start with a report-only policy, fix the violations, then enforce:
```
Content-Security-Policy: require-trusted-types-for 'script'; trusted-types app-sanitizer
```

### 5. Add a strict CSP as a second layer
```
Content-Security-Policy: script-src 'nonce-{random}' 'strict-dynamic'; object-src 'none'; base-uri 'none'
```
Generate a new nonce for each response, avoid `unsafe-inline` and `unsafe-eval`, and collect reports. CSP limits the damage of a missed encoding; it is not a replacement for encoding.

### 6. Limit the blast radius
- `HttpOnly`, `Secure`, `SameSite` cookies; no session tokens in `localStorage`.
- Re-authentication for sensitive changes.
- User content and uploads on a separate registrable domain (`kb/03-application/file-upload-security.md`).

## How to verify
- Unit-test templates: render `<b>x</b>` and `"><i>` as data and assert that they come back encoded.
- Lint for sinks and escape hatches with Semgrep or `eslint-plugin-no-unsanitized`, and fail the build on new ones.
- In an authorized DAST run, use a harmless unique marker in every input and look for it unencoded in each place the value appears, admin pages included.
- Confirm that the CSP header is present on error pages and has no `unsafe-inline`; watch violation reports for a new blocked source.
- Try to assign a plain string to `innerHTML` in the console of a page with Trusted Types enforced: it must throw.

## References
- [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html) · [DOM-based XSS Prevention](https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html) · [Content Security Policy](https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html)
- [MDN: Trusted Types API](https://developer.mozilla.org/en-US/docs/Web/API/Trusted_Types_API) · [web.dev: Prevent DOM-based XSS with Trusted Types](https://web.dev/articles/trusted-types)
- See also `kb/03-application/browser-client-side.md`, `kb/03-application/cross-site-request-forgery.md`, `kb/03-application/owasp-top10.md`
