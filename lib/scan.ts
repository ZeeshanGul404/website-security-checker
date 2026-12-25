import { lookup } from "node:dns/promises";
import { isBlockedIp, isIp } from "./ip";
import { validateScanUrl } from "./url";
import { evaluateChecks, type CheckResult } from "./checks";

/**
 * Server-side scanner with SSRF protection.
 *
 * Why this matters: this endpoint fetches a URL the user supplies. Without
 * protection, an attacker could ask it to fetch http://169.254.169.254
 * (cloud metadata), http://localhost:3000/admin, or internal network
 * addresses, turning the scanner into a proxy into private infrastructure
 * (Server-Side Request Forgery).
 *
 * Defences implemented here:
 *  1. URL validation (lib/url.ts): http/https only, no credentials,
 *     ports 80/443 only, no localhost/internal hostnames.
 *  2. DNS resolution check: resolve the hostname and block the request if
 *     ANY resolved address is private/reserved (lib/ip.ts).
 *  3. IP literals are checked directly, including IPv4-mapped IPv6.
 *  4. Redirects are followed manually (max 5) and every hop goes through
 *     the same validation + DNS checks, so a public URL cannot redirect
 *     the scanner into a private address.
 *  5. Short timeouts and headers-only handling (response body is discarded,
 *     never returned to the user).
 *
 * Known limitation (documented honestly in the README): there is a small
 * time-of-check/time-of-use gap between our DNS lookup and fetch's own DNS
 * lookup (DNS rebinding). Fully closing it requires connecting to the
 * validated IP directly with custom TLS SNI handling.
 */

export class ScanError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export interface ScanResult {
  inputUrl: string;
  finalUrl: string;
  statusCode: number;
  responseTimeMs: number;
  score: number;
  grade: string;
  checks: CheckResult[];
  headers: Record<string, string>;
  scannedAt: string;
}

const MAX_REDIRECTS = 5;
const REQUEST_TIMEOUT_MS = 8000;
const USER_AGENT =
  "WebSecChecker/1.0 (+https://github.com/ZeeshanGul404/website-security-checker; educational security-header scanner)";

// Only these response headers are echoed back to the user.
const HEADER_WHITELIST = [
  "content-type",
  "cache-control",
  "strict-transport-security",
  "content-security-policy",
  "x-content-type-options",
  "x-frame-options",
  "referrer-policy",
  "permissions-policy",
  "server",
  "x-powered-by",
];

async function assertHostIsPublic(hostname: string): Promise<void> {
  const host = hostname.toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");

  if (isIp(host)) {
    if (isBlockedIp(host)) {
      throw new ScanError(
        "That IP address is private or reserved and cannot be scanned. This tool only scans public websites.",
        400,
      );
    }
    return;
  }

  let records: { address: string }[];
  try {
    records = await lookup(host, { all: true, verbatim: true });
  } catch {
    throw new ScanError(
      "Could not resolve that hostname. Check the spelling and try again.",
      502,
    );
  }
  if (records.length === 0) {
    throw new ScanError("That hostname did not resolve to any address.", 502);
  }
  // Block if ANY answer is private: a hostname returning both public and
  // private addresses is a classic rebinding/SSRF trick.
  for (const record of records) {
    if (isBlockedIp(record.address)) {
      throw new ScanError(
        "That hostname resolves to a private or reserved IP address and cannot be scanned. This tool only scans public websites.",
        400,
      );
    }
  }
}

async function fetchHeadersOnly(url: URL): Promise<Response> {
  const attempt = async (method: "HEAD" | "GET"): Promise<Response> => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const res = await fetch(url.toString(), {
        method,
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "user-agent": USER_AGENT,
          accept: "text/html,application/xhtml+xml,*/*;q=0.8",
        },
        cache: "no-store",
      });
      // We only need headers. Discard the body so a huge/slow response
      // can't tie up the server.
      try {
        await res.body?.cancel();
      } catch {
        /* body already consumed/closed */
      }
      return res;
    } finally {
      clearTimeout(timer);
    }
  };

  try {
    const head = await attempt("HEAD");
    if (head.status === 405 || head.status === 501) {
      // Some servers refuse HEAD; retry with GET (body discarded).
      return await attempt("GET");
    }
    return head;
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new ScanError("The site took too long to respond (timed out after 8 seconds).", 504);
    }
    throw new ScanError(
      "Could not connect to that site. It may be down, blocking scanners, or the URL may be wrong.",
      502,
    );
  }
}

export async function scanWebsite(input: unknown): Promise<ScanResult> {
  const validation = validateScanUrl(input);
  if (!validation.ok) {
    throw new ScanError(validation.error, 400);
  }

  const startedAt = Date.now();
  const inputUrl = validation.url.toString();
  const startedOnHttp = validation.url.protocol === "http:";
  let current = validation.url;
  let response: Response | null = null;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    await assertHostIsPublic(current.hostname);
    response = await fetchHeadersOnly(current);

    const isRedirect = response.status >= 300 && response.status < 400;
    const location = response.headers.get("location");
    if (!isRedirect || !location) break;

    if (hop === MAX_REDIRECTS) {
      throw new ScanError("That site redirected too many times (more than 5).", 502);
    }
    let next: URL;
    try {
      next = new URL(location, current);
    } catch {
      throw new ScanError("That site sent an invalid redirect.", 502);
    }
    // Re-validate every redirect target from scratch (scheme, port,
    // credentials, hostname), then loop re-checks DNS for the new host.
    const revalidation = validateScanUrl(next.toString());
    if (!revalidation.ok) {
      throw new ScanError(`The site redirected to an address that cannot be scanned: ${revalidation.error}`, 400);
    }
    current = revalidation.url;
  }

  if (!response) {
    throw new ScanError("The scan failed unexpectedly.", 502);
  }

  const headers: Record<string, string | undefined> = {};
  const summary: Record<string, string> = {};
  for (const name of HEADER_WHITELIST) {
    const value = response.headers.get(name);
    if (value) {
      headers[name] = value;
      summary[name] = value.length > 300 ? `${value.slice(0, 300)}…` : value;
    }
  }
  const setCookies =
    typeof response.headers.getSetCookie === "function"
      ? response.headers.getSetCookie()
      : response.headers.get("set-cookie")
        ? [response.headers.get("set-cookie") as string]
        : [];

  const finalUrl = current.toString();
  const { checks, score, grade } = evaluateChecks({
    finalUrl,
    upgradedToHttps: startedOnHttp && current.protocol === "https:",
    headers,
    setCookies,
  });

  return {
    inputUrl,
    finalUrl,
    statusCode: response.status,
    responseTimeMs: Date.now() - startedAt,
    score,
    grade,
    checks,
    headers: summary,
    scannedAt: new Date().toISOString(),
  };
}
