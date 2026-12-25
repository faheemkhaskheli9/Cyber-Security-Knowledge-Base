# Cross-Site Request Forgery, Clickjacking and CORS

## What
Cross-site request forgery (CSRF) makes a victim's browser send a state-changing request to a site where the victim is logged in, and the browser attaches the session cookie by itself. Two neighbors share the same root, one site acting through another: **clickjacking**, where the victim clicks your page inside a hidden frame, and **CORS misconfiguration**, where you tell the browser that another origin may read your responses.

## Why it matters
- The attacker does not need to see the response: changing an email address, adding an admin or approving a payment is enough.
- Any credential the browser sends automatically is affected: cookies, HTTP Basic, Windows integrated authentication and client certificates. Internal tools and router pages are common victims.
- APIs that use an `Authorization` header set by JavaScript are not exposed to classic CSRF, but a bad CORS policy or XSS (`kb/03-application/cross-site-scripting.md`) can still expose them.

## Attacks
*How attackers abuse cross-site requests, for authorized testing only. Each item lists the defense.*

- **Forged form post**: a hidden form on another site submits to your endpoint. Defense: Fetch Metadata or origin check, CSRF token, `SameSite` cookies.
- **State change on GET**: an image tag or link is enough, and `SameSite=Lax` still sends cookies on top-level GET navigation. Defense: GET never changes state.
- **Login CSRF**: the victim is logged in to the attacker's account and enters data there. Defense: protect the login form too; new session at login.
- **Simple-request JSON**: a JSON endpoint that accepts `text/plain` needs no CORS preflight. Defense: require `application/json` and check the origin.
- **Sibling subdomain attack**: a compromised or user-controlled subdomain counts as same-site, so `SameSite` does not help, and it may set cookies for the parent. Defense: accept only `same-origin`, `__Host-` cookies, token bound to the session.
- **Method override**: a framework honors `_method=DELETE` on a request that skipped the check. Defense: run the check after override resolution, or turn override off.
- **Clickjacking**: a transparent frame lines up your "Confirm" button with the attacker's bait. Defense: `frame-ancestors`.
- **Reflected CORS origin**: the server echoes any `Origin` with `Access-Control-Allow-Credentials: true`, so any site can read private responses. Defense: exact-match allowlist.
- **Weak origin matching**: a prefix, suffix or loose pattern match accepts `example.com.attacker.test`, or `null` is trusted. Defense: compare whole origins.

## Defenses
### 1. Reject cross-site requests on the server
Browsers send `Sec-Fetch-Site`, which page scripts cannot forge. OWASP treats it as the primary signal, with a mandatory fallback for clients that omit it:
1. Allow safe methods (`GET`, `HEAD`, `OPTIONS`), which must not change state.
2. If `Sec-Fetch-Site` is `same-origin` or `none`, allow. If it is `cross-site`, refuse. Allow `same-site` only if you trust every subdomain.
3. If the header is missing, compare `Origin` (then `Referer`) with your own origin and refuse a mismatch.
4. Exempt only endpoints meant for cross-site callers, such as signed webhooks, by explicit list.

Go 1.25 ships this logic as `http.CrossOriginProtection`. The headers are sent only to trustworthy URLs, so serve HTTPS with HSTS.

### 2. Use your framework's CSRF tokens
Keep built-in protection on. Synchronizer tokens suit server-side sessions; stateless apps can use a signed double-submit cookie whose HMAC covers the session ID. A plain double-submit cookie without that binding fails if an attacker can set cookies. Never put a token in a URL.

### 3. Set cookie attributes
```
Set-Cookie: __Host-session=<opaque>; Path=/; Secure; HttpOnly; SameSite=Lax
```
Treat `SameSite` as defense in depth, not as the only control. Use `Strict` for admin tools.

### 4. Ask again for high-impact actions
Require re-authentication or a passkey prompt for password, email, payout and permission changes.

### 5. Refuse framing
```
Content-Security-Policy: frame-ancestors 'none'
X-Frame-Options: DENY
```
`frame-ancestors` is the current control; keep `X-Frame-Options` for old clients. List exact partners if you must be embedded.

### 6. Keep CORS narrow
- Send no CORS headers unless a cross-origin browser client needs the endpoint.
- Compare the full origin against a list, echo only a match, and send `Vary: Origin`.
- Never trust `null`, and never combine a wildcard with credentials.
- CORS controls who may read a response. It does not stop the request, so it is not a CSRF defense or an authorization check.

## How to verify
```sh
# Refused: cross-site state change
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H 'Sec-Fetch-Site: cross-site' -b "$TEST_COOKIE" https://app.example.test/account/email
# Refused: header missing and foreign Origin
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H 'Origin: https://other.example' -b "$TEST_COOKIE" https://app.example.test/account/email
# Must not echo the foreign origin
curl -sI -H 'Origin: https://other.example' https://api.example.test/me | grep -i access-control
```
- Test in CI that every non-GET route refuses a cross-site request, so that a new route cannot skip the middleware.
- Search routes for GET handlers that write.
- Load the app in a frame on another origin and confirm that it stays blank.
- Log refused cross-site requests with the route and origin; a rise points to an attack or a broken integration.

## References
- [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) · [Clickjacking Defense](https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html) · [HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)
- [W3C Fetch Metadata Request Headers](https://www.w3.org/TR/fetch-metadata/) · [Go `http.CrossOriginProtection`](https://pkg.go.dev/net/http@go1.25#CrossOriginProtection)
- See also `kb/03-application/browser-client-side.md`, `kb/03-application/graphql-security.md`, `kb/03-application/websocket-security.md`, `kb/05-identity-crypto/oauth-oidc-security.md`
