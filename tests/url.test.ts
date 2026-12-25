import { test } from "node:test";
import assert from "node:assert/strict";
import { validateScanUrl } from "../lib/url.ts";

test("accepts normal https/http URLs", () => {
  const a = validateScanUrl("https://example.com");
  assert.equal(a.ok, true);
  const b = validateScanUrl("http://neverssl.com/path?q=1");
  assert.equal(b.ok, true);
});

test("adds https:// when only a domain is typed", () => {
  const r = validateScanUrl("example.com");
  assert.equal(r.ok, true);
  if (r.ok) assert.equal(r.url.protocol, "https:");
});

test("rejects non-http schemes", () => {
  for (const u of ["ftp://example.com", "file:///etc/passwd", "gopher://example.com"]) {
    assert.equal(validateScanUrl(u).ok, false, u);
  }
});

test("rejects credentials in URL", () => {
  assert.equal(validateScanUrl("https://user:pass@example.com").ok, false);
  assert.equal(validateScanUrl("https://admin@example.com").ok, false);
});

test("rejects non-standard ports, allows 80/443", () => {
  assert.equal(validateScanUrl("https://example.com:8443").ok, false);
  assert.equal(validateScanUrl("http://example.com:22").ok, false);
  assert.equal(validateScanUrl("https://example.com:443").ok, true);
  assert.equal(validateScanUrl("http://example.com:80").ok, true);
});

test("rejects localhost and internal hostnames", () => {
  for (const u of [
    "http://localhost",
    "http://localhost:3000",
    "http://server.local",
    "https://db.internal",
    "http://intranet",
  ]) {
    assert.equal(validateScanUrl(u).ok, false, u);
  }
});

test("rejects empty / non-string / garbage input", () => {
  assert.equal(validateScanUrl("").ok, false);
  assert.equal(validateScanUrl("   ").ok, false);
  assert.equal(validateScanUrl(undefined).ok, false);
  assert.equal(validateScanUrl(123).ok, false);
  assert.equal(validateScanUrl("http://").ok, false);
});

test("IP literals pass URL validation (SSRF IP check decides later)", () => {
  // validateScanUrl only checks shape; lib/scan.ts blocks private IPs.
  assert.equal(validateScanUrl("http://127.0.0.1").ok, true);
  assert.equal(validateScanUrl("http://[::1]").ok, true);
  assert.equal(validateScanUrl("https://8.8.8.8").ok, true);
});
