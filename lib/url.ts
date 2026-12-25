/**
 * URL normalisation + validation for the scanner.
 * Pure functions (no network) so they can be unit-tested directly.
 * DNS/SSRF checks live in lib/scan.ts.
 */

export type UrlValidation =
  | { ok: true; url: URL }
  | { ok: false; error: string };

const BLOCKED_HOST_SUFFIXES = [".local", ".internal", ".intranet", ".corp", ".home", ".lan"];

/**
 * Normalise user input into a URL we are willing to scan.
 * - Adds https:// when the user types just a domain ("example.com").
 * - Only http/https are allowed.
 * - Credentials in the URL (https://user:pass@host) are rejected: they are a
 *   phishing trick and have no place in a header scan.
 * - Only ports 80 and 443 are allowed, so the scanner can't be used to probe
 *   other services (databases, admin panels, SSH, ...).
 * - localhost and internal-looking hostnames are rejected by name; DNS
 *   results are additionally checked against private IP ranges in scan.ts.
 */
export function validateScanUrl(input: unknown): UrlValidation {
  if (typeof input !== "string" || input.trim() === "") {
    return { ok: false, error: "Please enter a website URL." };
  }
  let raw = input.trim();
  if (raw.length > 2048) {
    return { ok: false, error: "That URL is too long." };
  }
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw)) {
    raw = `https://${raw}`;
  }

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, error: "That doesn't look like a valid URL. Try something like https://example.com" };
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { ok: false, error: "Only http:// and https:// websites can be scanned." };
  }
  if (url.username || url.password) {
    return { ok: false, error: "URLs with a username/password inside them are not allowed." };
  }
  if (url.port !== "" && url.port !== "80" && url.port !== "443") {
    return {
      ok: false,
      error: "Only standard web ports (80 and 443) can be scanned, so the tool can't be used to probe other services.",
    };
  }

  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (host === "") {
    return { ok: false, error: "That URL has no hostname." };
  }
  if (host === "localhost" || BLOCKED_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    return { ok: false, error: "Local and internal addresses cannot be scanned." };
  }
  // A bare word with no dot (e.g. "intranet") is almost certainly an
  // internal hostname, not a public website. IP literals are handled by
  // the SSRF IP checks; IPv6 literals contain ":" and no dot requirement.
  const isIpLiteral = host.includes(":") || /^[0-9.]+$/.test(host);
  if (!isIpLiteral && !host.includes(".")) {
    return { ok: false, error: "Please enter a full website address, like https://example.com" };
  }

  url.hash = "";
  return { ok: true, url };
}
