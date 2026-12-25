import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateChecks, gradeForScore } from "../lib/checks.ts";

const STRONG_HEADERS = {
  "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
  "content-security-policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  server: "cloudflare",
};

test("a well-configured HTTPS site scores 100 / A", () => {
  const r = evaluateChecks({
    finalUrl: "https://example.com/",
    upgradedToHttps: false,
    headers: STRONG_HEADERS,
    setCookies: ["session=abc; Secure; HttpOnly; SameSite=Lax; Path=/"],
  });
  assert.equal(r.score, 100);
  assert.equal(r.grade, "A");
  assert.ok(r.checks.every((c) => c.status === "pass"));
});

test("a bare HTTP site with no headers scores very low / F", () => {
  const r = evaluateChecks({
    finalUrl: "http://neverssl.com/",
    upgradedToHttps: false,
    headers: { server: "Apache/2.4.41 (Ubuntu)" },
    setCookies: [],
  });
  assert.ok(r.score < 40, `score was ${r.score}`);
  assert.equal(r.grade, "F");
  const https = r.checks.find((c) => c.id === "https");
  assert.equal(https?.status, "fail");
});

test("http -> https redirect is credited", () => {
  const r = evaluateChecks({
    finalUrl: "https://example.com/",
    upgradedToHttps: true,
    headers: STRONG_HEADERS,
    setCookies: [],
  });
  const https = r.checks.find((c) => c.id === "https");
  assert.equal(https?.status, "pass");
  assert.equal(https?.points, 20);
});

test("weak CSP with unsafe-inline warns and loses points", () => {
  const r = evaluateChecks({
    finalUrl: "https://example.com/",
    upgradedToHttps: false,
    headers: {
      ...STRONG_HEADERS,
      "content-security-policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
    },
    setCookies: [],
  });
  const csp = r.checks.find((c) => c.id === "csp");
  assert.equal(csp?.status, "warn");
  assert.equal(csp?.points, 10);
});

test("short HSTS max-age warns", () => {
  const r = evaluateChecks({
    finalUrl: "https://example.com/",
    upgradedToHttps: false,
    headers: { ...STRONG_HEADERS, "strict-transport-security": "max-age=3600" },
    setCookies: [],
  });
  const hsts = r.checks.find((c) => c.id === "hsts");
  assert.equal(hsts?.status, "warn");
});

test("cookies without flags lose points; no cookies is fine", () => {
  const bad = evaluateChecks({
    finalUrl: "https://example.com/",
    upgradedToHttps: false,
    headers: STRONG_HEADERS,
    setCookies: ["session=abc; Path=/"],
  });
  const badCookies = bad.checks.find((c) => c.id === "cookies");
  assert.equal(badCookies?.status, "fail");
  assert.equal(badCookies?.points, 0);

  const none = evaluateChecks({
    finalUrl: "https://example.com/",
    upgradedToHttps: false,
    headers: STRONG_HEADERS,
    setCookies: [],
  });
  assert.equal(none.checks.find((c) => c.id === "cookies")?.points, 10);
});

test("version disclosure warns", () => {
  const r = evaluateChecks({
    finalUrl: "https://example.com/",
    upgradedToHttps: false,
    headers: { ...STRONG_HEADERS, server: "nginx/1.24.0", "x-powered-by": "PHP/8.2.1" },
    setCookies: [],
  });
  const disclosure = r.checks.find((c) => c.id === "info-disclosure");
  assert.equal(disclosure?.status, "warn");
  assert.equal(disclosure?.points, 2);
});

test("grade bands", () => {
  assert.equal(gradeForScore(100), "A");
  assert.equal(gradeForScore(90), "A");
  assert.equal(gradeForScore(89), "B");
  assert.equal(gradeForScore(75), "B");
  assert.equal(gradeForScore(60), "C");
  assert.equal(gradeForScore(40), "D");
  assert.equal(gradeForScore(39), "F");
  assert.equal(gradeForScore(0), "F");
});

test("max points add up to 100", () => {
  const r = evaluateChecks({
    finalUrl: "https://example.com/",
    upgradedToHttps: false,
    headers: {},
    setCookies: [],
  });
  assert.equal(
    r.checks.reduce((sum, c) => sum + c.maxPoints, 0),
    100,
  );
});
