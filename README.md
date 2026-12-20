# Security Headers Checker

A small, educational JavaScript tool that grades a website's **HTTP security
headers** — Content-Security-Policy, HSTS, clickjacking protection,
`nosniff`, Referrer-Policy, Permissions-Policy, cookie flags and more — and
explains every problem and its fix in plain English.

Built in public by [MH Jubayer](https://github.com/mhjubayerofficial) while
studying Computer Network and Protocol Technology and building a career in
cybersecurity.

## The one rule

**It never visits any website.** No fetching, no scanning. You paste the
response headers yourself (from `curl -I https://your-site.example` or your
browser's DevTools → Network → Response Headers) and everything is graded
locally, in your browser or in Node. Only check sites you own or are
authorised to test.

## What it grades

| Check | Why it matters |
|---|---|
| Content-Security-Policy | Limits where scripts may load from; catches `'unsafe-inline'`, `'unsafe-eval'`, `*`, report-only policies |
| Strict-Transport-Security | Forces HTTPS, blocks SSL-stripping; checks `max-age` and `includeSubDomains` |
| X-Frame-Options / `frame-ancestors` | Clickjacking protection; flags obsolete `ALLOW-FROM` |
| X-Content-Type-Options | `nosniff` stops MIME-sniffing an upload into a script |
| Referrer-Policy | Stops full URLs (tokens, private paths) leaking to other sites |
| Permissions-Policy | Locks down camera / microphone / geolocation |
| Cross-Origin-Opener-Policy | Severs popup window references from other origins |
| Set-Cookie flags | `Secure`, `HttpOnly`, `SameSite` on every cookie in the paste |
| Server / X-Powered-By | Flags exact version numbers advertised to attackers |

Each check scores points, explains the risk like a human, and gives the exact
header to add. The result includes a copy-paste starter set:

```http
Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'
Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Cross-Origin-Opener-Policy: same-origin
```

## Honest limits

Headers are **one layer** of defence. A grade A does not prove a site is
secure (the app behind the headers can still have bugs), and a grade F does
not prove it can be hacked. Test your policy changes on staging first — a
too-strict CSP can break your own site's scripts, and HSTS with
`includeSubDomains`/preload is hard to undo.

## Browser demo

Open `index.html` locally (or the GitHub Pages demo once published), paste
headers, read the grade. The built-in examples are fictional.

## Usage

```js
import { gradeHeaders } from "./src/headers.js";

const r = gradeHeaders(`HTTP/2 200
strict-transport-security: max-age=31536000; includeSubDomains
x-content-type-options: nosniff`);

r.grade;                 // "D" — good start, but no CSP / framing yet
r.checks[0].title;       // "No Content-Security-Policy"
r.suggestedHeaders;      // copy-paste starter set
```

Accepts raw header text, `curl -i` output, a JSON string, or a plain object.

## Run the tests

```bash
npm test
```

## Roadmap

- [x] Header grader + explanations + fixes + tests
- [ ] Browser demo on GitHub Pages
- [ ] Per-server fix snippets (nginx / Apache / Express / Cloudflare)
- [ ] Bengali / Chinese explanations for students back home

## License

MIT
