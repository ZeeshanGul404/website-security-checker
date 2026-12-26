# 🛡️ WebSec Checker — Website Security Header Scanner

Enter a website URL and get a **0–100 security score with a grade (A–F)**.
The scan runs on the server: it follows redirects, reads the site's response
headers, and explains every finding in plain language with the fix.

**Live demo:** https://website-security-checker-dun.vercel.app

## Features

- 🔍 **Score + grade** with a visual score ring, final URL after redirects,
  HTTP status and response time
- 🔒 **Transport checks** — HTTPS, http→https redirect, HSTS strength
- 🧱 **Security headers** — Content-Security-Policy (including weak
  `'unsafe-inline'` / `'unsafe-eval'` / wildcard detection),
  X-Content-Type-Options, clickjacking protection (X-Frame-Options or CSP
  `frame-ancestors`), Referrer-Policy, Permissions-Policy
- 🍪 **Cookie flags** — Secure, HttpOnly, SameSite
- 🕵️ **Information disclosure** — Server / X-Powered-By version leaks
- 📋 **Copyable report** to share findings with a site owner
- 🕘 **Recent scans history** (saved in your browser's localStorage)
- 🌙 Dark, responsive, accessible UI

## How scoring works

| Check | Points |
| --- | ---: |
| HTTPS encryption (incl. http→https redirect) | 20 |
| Content-Security-Policy | 20 |
| HSTS (Strict-Transport-Security) | 15 |
| X-Content-Type-Options (`nosniff`) | 10 |
| Clickjacking protection | 10 |
| Cookie flags (Secure / HttpOnly / SameSite) | 10 |
| Referrer-Policy | 5 |
| Permissions-Policy | 5 |
| Information disclosure | 5 |
| **Total** | **100** |

Grades: **A** ≥ 90 · **B** ≥ 75 · **C** ≥ 60 · **D** ≥ 40 · **F** < 40.
Partial credit is given for weak-but-present settings (e.g. short HSTS
`max-age`, CSP with `'unsafe-inline'`).

## SSRF protection (the interesting part)

This app fetches a URL the user supplies, which is exactly how
**Server-Side Request Forgery** attacks work: without protection, someone
could make the server fetch `http://169.254.169.254` (cloud metadata),
`http://localhost:3000/admin`, or internal network addresses.

Defences implemented in [`lib/scan.ts`](lib/scan.ts), [`lib/ip.ts`](lib/ip.ts)
and [`lib/url.ts`](lib/url.ts):

1. **URL validation** — only `http`/`https`, no credentials in the URL,
   only ports 80/443 (so it can't probe databases/admin panels), no
   `localhost` or internal-looking hostnames (`.local`, `.internal`, …).
2. **DNS checks** — the hostname is resolved first and the request is
   blocked if *any* resolved address is private/reserved: loopback,
   RFC1918 private, link-local (incl. cloud metadata), CGNAT, multicast,
   documentation/benchmarking ranges, IPv6 loopback/link-local/unique-local,
   and IPv4-mapped IPv6 forms like `::ffff:127.0.0.1`.
3. **Redirects followed manually** (max 5), with the full validation +
   DNS checks repeated on **every hop**, so a public URL can't redirect
   the scanner into a private address.
4. **Headers only** — HEAD request first (GET fallback), response body is
   discarded and never returned; 8-second timeouts; only a whitelist of
   response headers is echoed back.
5. **Rate limiting** — max 10 scans/minute per IP (in-memory; see
   limitations).

**Known limitation:** there is a small time-of-check/time-of-use gap between
our DNS lookup and the fetch library's own DNS lookup (DNS rebinding).
Fully closing it requires connecting to the validated IP directly with
custom TLS SNI/Host handling. The any-address-is-private rule above makes
the common rebinding tricks much harder, but this is an educational tool,
not a hardened security boundary.

**Rate-limit limitation:** the limiter is in-memory, so on serverless
hosting (Vercel) each function instance counts separately. It's a speed
bump against casual abuse, not a hard guarantee — a shared store such as
Upstash Redis would be the production upgrade.

## Tech stack

- **Next.js** (App Router) + **TypeScript**
- **Tailwind CSS**
- Node.js server-side scanning (`node:dns`, `fetch`) — no API keys needed
- Unit tests with the built-in **node:test** runner

The app also sends strong security headers itself (CSP, HSTS, nosniff,
frame protection…) — see [`next.config.ts`](next.config.ts). Practise what
you preach.

## Run locally

```bash
npm install
npm run dev
```

Open http://localhost:3000

## Tests

```bash
npm test
```

Covers IP classification (private/public IPv4 + IPv6, mapped addresses),
URL validation, and the scoring logic.

## Deploy on Vercel

1. Push this repo to GitHub.
2. Import it in [Vercel](https://vercel.com/new) — no environment variables
   or settings needed (framework preset: Next.js).
3. Deploy, then add the live URL at the top of this README and in the
   repo's About section.

## Disclaimer

Educational tool. It only reads a site's response headers and configuration —
it does not exploit vulnerabilities, test logins, or scan ports. Only scan
websites you own or have permission to test. A high score does not guarantee
a site is secure, and a low score doesn't prove it's been hacked.

## Author

**Zeeshan Gul** — Frontend Developer (React, Next.js, TypeScript) exploring
cybersecurity & AI · Pakistan
GitHub: [@ZeeshanGul404](https://github.com/ZeeshanGul404)

Companion project: [PhishGuard](https://github.com/ZeeshanGul404/phishing-link-checker)
— checks suspicious *links* for phishing red flags.
