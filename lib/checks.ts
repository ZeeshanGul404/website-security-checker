/**
 * Security-header checks and scoring.
 * Pure logic: given the final URL + response headers, produce findings.
 * Kept separate from networking so it can be unit-tested directly.
 *
 * Scoring (100 points total, documented in the README):
 *   HTTPS transport ............ 20
 *   Content-Security-Policy .... 20
 *   HSTS ....................... 15
 *   X-Content-Type-Options ..... 10
 *   Clickjacking protection .... 10
 *   Cookie flags ............... 10
 *   Referrer-Policy ............  5
 *   Permissions-Policy .........  5
 *   Information disclosure .....  5
 */

export type CheckStatus = "pass" | "warn" | "fail";

export interface CheckResult {
  id: string;
  title: string;
  group: string;
  status: CheckStatus;
  detail: string;
  fix: string;
  points: number;
  maxPoints: number;
}

export interface ScanInput {
  /** Final URL after following redirects. */
  finalUrl: string;
  /** True when the user asked for http:// but ended up on https://. */
  upgradedToHttps: boolean;
  /** Response headers, lower-case names. */
  headers: Record<string, string | undefined>;
  /** Raw Set-Cookie header values, if any. */
  setCookies: string[];
}

export function gradeForScore(score: number): string {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function check(
  id: string,
  title: string,
  group: string,
  status: CheckStatus,
  detail: string,
  fix: string,
  points: number,
  maxPoints: number,
): CheckResult {
  return { id, title, group, status, detail, fix, points, maxPoints };
}

export function evaluateChecks(input: ScanInput): {
  checks: CheckResult[];
  score: number;
  grade: string;
} {
  const h = input.headers;
  const isHttps = input.finalUrl.toLowerCase().startsWith("https://");
  const checks: CheckResult[] = [];

  // --- Transport / HTTPS (20) -------------------------------------------
  if (isHttps && input.upgradedToHttps) {
    checks.push(check(
      "https", "HTTPS encryption", "Transport / HTTPS", "pass",
      "The site redirected http:// to https://, so visitors are encrypted automatically.",
      "No action needed. Keep the redirect and add HSTS (below) so browsers skip http entirely.",
      20, 20,
    ));
  } else if (isHttps) {
    checks.push(check(
      "https", "HTTPS encryption", "Transport / HTTPS", "pass",
      "The site is served over HTTPS, so traffic between visitors and the site is encrypted.",
      "No action needed.",
      20, 20,
    ));
  } else {
    checks.push(check(
      "https", "HTTPS encryption", "Transport / HTTPS", "fail",
      "The site is served over plain HTTP. Anyone on the network (e.g. public Wi-Fi) can read or change the traffic, including passwords.",
      "Install a TLS certificate (free via Let's Encrypt), serve the site over https:// and redirect all http:// traffic to it.",
      0, 20,
    ));
  }

  // --- HSTS (15) ---------------------------------------------------------
  const hsts = h["strict-transport-security"];
  if (!isHttps) {
    checks.push(check(
      "hsts", "HSTS (Strict-Transport-Security)", "Transport / HTTPS", "fail",
      "HSTS only works over HTTPS, and this site is not using HTTPS.",
      "Enable HTTPS first, then add: Strict-Transport-Security: max-age=63072000; includeSubDomains",
      0, 15,
    ));
  } else if (!hsts) {
    checks.push(check(
      "hsts", "HSTS (Strict-Transport-Security)", "Transport / HTTPS", "fail",
      "No HSTS header. A visitor typing the domain without https:// can be intercepted before the redirect (SSL-stripping).",
      "Add: Strict-Transport-Security: max-age=63072000; includeSubDomains (add preload once you are sure every subdomain supports HTTPS).",
      0, 15,
    ));
  } else {
    const m = /max-age\s*=\s*"?(\d+)"?/i.exec(hsts);
    const maxAge = m ? Number(m[1]) : 0;
    if (maxAge >= 15552000) {
      checks.push(check(
        "hsts", "HSTS (Strict-Transport-Security)", "Transport / HTTPS", "pass",
        `HSTS is enabled with max-age=${maxAge}${/includesubdomains/i.test(hsts) ? " and includeSubDomains" : ""}. Browsers will refuse plain HTTP for this site.`,
        "No action needed.",
        15, 15,
      ));
    } else {
      checks.push(check(
        "hsts", "HSTS (Strict-Transport-Security)", "Transport / HTTPS", "warn",
        `HSTS is present but max-age=${maxAge} is short (under 180 days), so protection expires quickly.`,
        "Raise it to at least max-age=15552000 (180 days); 63072000 (2 years) is recommended.",
        8, 15,
      ));
    }
  }

  // --- Content-Security-Policy (20) --------------------------------------
  const csp = h["content-security-policy"];
  if (!csp) {
    checks.push(check(
      "csp", "Content-Security-Policy (CSP)", "Security Headers", "fail",
      "No CSP header. If an attacker finds a cross-site scripting (XSS) hole, nothing limits what injected scripts can do.",
      "Add a Content-Security-Policy header, starting with: default-src 'self'; object-src 'none'; base-uri 'self'. Tighten it for your site's scripts/styles/images.",
      0, 20,
    ));
  } else {
    const weak: string[] = [];
    if (/'unsafe-inline'/i.test(csp)) weak.push("'unsafe-inline'");
    if (/'unsafe-eval'/i.test(csp)) weak.push("'unsafe-eval'");
    if (/(^|[\s;])\*([\s;]|$)/.test(csp)) weak.push("wildcard * source");
    if (weak.length > 0) {
      checks.push(check(
        "csp", "Content-Security-Policy (CSP)", "Security Headers", "warn",
        `CSP is present but weakened by ${weak.join(", ")}, which lets injected inline scripts run and reduces XSS protection.`,
        "Remove 'unsafe-inline'/'unsafe-eval' (use nonces or hashes for your own scripts) and replace wildcard sources with specific trusted domains.",
        10, 20,
      ));
    } else {
      checks.push(check(
        "csp", "Content-Security-Policy (CSP)", "Security Headers", "pass",
        "A Content-Security-Policy is present without the common unsafe relaxations, limiting what injected scripts could do.",
        "No action needed. Keep reviewing it as you add third-party scripts.",
        20, 20,
      ));
    }
  }

  // --- X-Content-Type-Options (10) ---------------------------------------
  const xcto = (h["x-content-type-options"] || "").toLowerCase();
  if (xcto.includes("nosniff")) {
    checks.push(check(
      "x-content-type-options", "X-Content-Type-Options", "Security Headers", "pass",
      "Set to nosniff, so browsers won't guess file types — this stops uploaded files being treated as scripts.",
      "No action needed.",
      10, 10,
    ));
  } else {
    checks.push(check(
      "x-content-type-options", "X-Content-Type-Options", "Security Headers", "fail",
      "Missing. Browsers may 'sniff' a file's type and run an uploaded image/text file as JavaScript.",
      "Add: X-Content-Type-Options: nosniff",
      0, 10,
    ));
  }

  // --- Clickjacking protection (10) --------------------------------------
  const xfo = (h["x-frame-options"] || "").toUpperCase();
  const frameAncestors = csp ? /frame-ancestors\s+([^;]+)/i.exec(csp) : null;
  if (xfo.includes("DENY") || xfo.includes("SAMEORIGIN")) {
    checks.push(check(
      "frame-protection", "Clickjacking protection", "Security Headers", "pass",
      `X-Frame-Options is ${xfo.trim()}, so other sites cannot embed this page in a frame to trick clicks.`,
      "No action needed.",
      10, 10,
    ));
  } else if (frameAncestors && !frameAncestors[1].includes("*")) {
    checks.push(check(
      "frame-protection", "Clickjacking protection", "Security Headers", "pass",
      `CSP frame-ancestors is set (${frameAncestors[1].trim()}), controlling who may embed this page.`,
      "No action needed.",
      10, 10,
    ));
  } else {
    checks.push(check(
      "frame-protection", "Clickjacking protection", "Security Headers", "fail",
      "No X-Frame-Options or CSP frame-ancestors. Another site can embed this page invisibly and trick users into clicking (clickjacking).",
      "Add X-Frame-Options: DENY (or SAMEORIGIN if you frame your own pages), or frame-ancestors 'none' in your CSP.",
      0, 10,
    ));
  }

  // --- Referrer-Policy (5) ------------------------------------------------
  const referrer = h["referrer-policy"];
  if (referrer) {
    const weakReferrer = /unsafe-url/i.test(referrer);
    checks.push(check(
      "referrer-policy", "Referrer-Policy", "Security Headers",
      weakReferrer ? "warn" : "pass",
      weakReferrer
        ? "Referrer-Policy is unsafe-url, which leaks full URLs (sometimes containing tokens) to other sites."
        : `Referrer-Policy is set (${referrer.trim()}), controlling how much URL information is shared with other sites.`,
      weakReferrer
        ? "Change it to strict-origin-when-cross-origin or no-referrer."
        : "No action needed.",
      weakReferrer ? 2 : 5, 5,
    ));
  } else {
    checks.push(check(
      "referrer-policy", "Referrer-Policy", "Security Headers", "fail",
      "Missing. Full page URLs may leak to third-party sites when visitors click external links.",
      "Add: Referrer-Policy: strict-origin-when-cross-origin",
      0, 5,
    ));
  }

  // --- Permissions-Policy (5) ---------------------------------------------
  const permissions = h["permissions-policy"];
  if (permissions) {
    checks.push(check(
      "permissions-policy", "Permissions-Policy", "Security Headers", "pass",
      "Permissions-Policy is set, limiting browser features (camera, microphone, location…) for this page and embedded content.",
      "No action needed.",
      5, 5,
    ));
  } else {
    checks.push(check(
      "permissions-policy", "Permissions-Policy", "Security Headers", "fail",
      "Missing. Embedded third-party content could request camera/microphone/location access under your site's name.",
      "Add e.g.: Permissions-Policy: camera=(), microphone=(), geolocation=()",
      0, 5,
    ));
  }

  // --- Cookie flags (10) ---------------------------------------------------
  if (input.setCookies.length === 0) {
    checks.push(check(
      "cookies", "Cookie security flags", "Cookies", "pass",
      "The site set no cookies on this response, so there are no cookie flags to get wrong.",
      "No action needed. When you do set cookies, use Secure, HttpOnly and SameSite.",
      10, 10,
    ));
  } else {
    let secure = 0;
    let httpOnly = 0;
    let sameSite = 0;
    for (const cookie of input.setCookies) {
      if (/;\s*secure\b/i.test(cookie)) secure++;
      if (/;\s*httponly\b/i.test(cookie)) httpOnly++;
      if (/;\s*samesite\s*=/i.test(cookie)) sameSite++;
    }
    const total = input.setCookies.length;
    const problems: string[] = [];
    if (secure < total) problems.push(`${total - secure}/${total} cookie(s) missing Secure (can leak over HTTP)`);
    if (httpOnly < total) problems.push(`${total - httpOnly}/${total} missing HttpOnly (readable by JavaScript/XSS)`);
    if (sameSite < total) problems.push(`${total - sameSite}/${total} missing SameSite (CSRF risk)`);
    if (problems.length === 0) {
      checks.push(check(
        "cookies", "Cookie security flags", "Cookies", "pass",
        `All ${total} cookie(s) use Secure, HttpOnly and SameSite.`,
        "No action needed.",
        10, 10,
      ));
    } else {
      const goodFlags = secure + httpOnly + sameSite;
      const points = Math.round((goodFlags / (total * 3)) * 10);
      checks.push(check(
        "cookies", "Cookie security flags", "Cookies",
        points >= 5 ? "warn" : "fail",
        `Cookie flag problems: ${problems.join("; ")}.`,
        "Set cookies with: Secure; HttpOnly; SameSite=Lax (or Strict for session cookies).",
        points, 10,
      ));
    }
  }

  // --- Information disclosure (5) ------------------------------------------
  const server = h["server"];
  const poweredBy = h["x-powered-by"];
  const leaky: string[] = [];
  if (server && /\d/.test(server)) leaky.push(`Server: ${server.trim()}`);
  if (poweredBy) leaky.push(`X-Powered-By: ${poweredBy.trim()}`);
  if (leaky.length > 0) {
    checks.push(check(
      "info-disclosure", "Information disclosure", "Information Disclosure", "warn",
      `The site advertises its software versions (${leaky.join(", ")}), which helps attackers pick known exploits.`,
      "Remove or genericise the Server and X-Powered-By headers in your server/framework config.",
      2, 5,
    ));
  } else {
    checks.push(check(
      "info-disclosure", "Information disclosure", "Information Disclosure", "pass",
      server
        ? `Server header is generic ("${server.trim()}") and no X-Powered-By version is advertised.`
        : "No Server version or X-Powered-By header is advertised.",
      "No action needed.",
      5, 5,
    ));
  }

  const score = checks.reduce((sum, c) => sum + c.points, 0);
  return { checks, score, grade: gradeForScore(score) };
}
