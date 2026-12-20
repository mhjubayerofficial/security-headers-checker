import { test } from "node:test";
import assert from "node:assert/strict";
import { gradeHeaders, parseHeaders } from "../src/headers.js";

const check = (r, id) => r.checks.find((c) => c.id === id);

const STRONG = `HTTP/2 200
content-type: text/html; charset=utf-8
content-security-policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'
strict-transport-security: max-age=31536000; includeSubDomains; preload
x-content-type-options: nosniff
referrer-policy: strict-origin-when-cross-origin
permissions-policy: camera=(), microphone=(), geolocation=()
cross-origin-opener-policy: same-origin
set-cookie: session=abc123; Secure; HttpOnly; SameSite=Lax; Path=/
server: nginx`;

test("strong header set grades A", () => {
  const r = gradeHeaders(STRONG);
  assert.equal(r.ok, true);
  assert.equal(r.grade, "A");
  assert.ok(r.score >= 90);
  assert.equal(check(r, "csp").status, "pass");
  assert.equal(check(r, "cookies").status, "pass");
});

test("bare response grades F with the big four failing", () => {
  const r = gradeHeaders("HTTP/1.1 200 OK\ncontent-type: text/html\nserver: Apache/2.4.49 (Unix)");
  assert.equal(r.grade, "F");
  assert.equal(check(r, "csp").status, "fail");
  assert.equal(check(r, "hsts").status, "fail");
  assert.equal(check(r, "framing").status, "fail");
  assert.equal(check(r, "nosniff").status, "fail");
  assert.equal(check(r, "info-leak").status, "warn");
});

test("empty paste is a friendly error, not a grade", () => {
  const r = gradeHeaders("   ");
  assert.equal(r.ok, false);
  assert.match(r.error, /Paste some response headers/);
});

test("unsafe-inline CSP is flagged, not passed", () => {
  const r = gradeHeaders(
    "content-security-policy: default-src 'self' 'unsafe-inline' 'unsafe-eval'");
  const csp = check(r, "csp");
  assert.notEqual(csp.status, "pass");
  assert.match(csp.explanation, /unsafe-inline/);
  assert.match(csp.explanation, /unsafe-eval/);
});

test("report-only CSP warns that it blocks nothing", () => {
  const r = gradeHeaders("content-security-policy-report-only: default-src 'self'");
  assert.equal(check(r, "csp").status, "warn");
  assert.match(check(r, "csp").title, /report-only/);
});

test("short HSTS max-age and missing includeSubDomains lose points", () => {
  const r = gradeHeaders("strict-transport-security: max-age=86400");
  const hsts = check(r, "hsts");
  assert.equal(hsts.status, "warn");
  assert.match(hsts.explanation, /86400/);
  assert.match(hsts.explanation, /includeSubDomains/);
});

test("HSTS max-age=0 means switched off", () => {
  const r = gradeHeaders("strict-transport-security: max-age=0");
  assert.equal(check(r, "hsts").points, 0);
});

test("X-Frame-Options DENY passes framing", () => {
  const r = gradeHeaders("x-frame-options: DENY");
  assert.equal(check(r, "framing").status, "pass");
});

test("obsolete ALLOW-FROM warns", () => {
  const r = gradeHeaders("x-frame-options: ALLOW-FROM https://example.com");
  assert.equal(check(r, "framing").status, "warn");
});

test("CSP frame-ancestors satisfies framing without X-Frame-Options", () => {
  const r = gradeHeaders("content-security-policy: default-src 'self'; frame-ancestors 'none'; object-src 'none'");
  assert.equal(check(r, "framing").status, "pass");
});

test("unsafe-url referrer policy fails", () => {
  const r = gradeHeaders("referrer-policy: unsafe-url");
  assert.equal(check(r, "referrer").status, "fail");
});

test("cookie without flags is called out by name", () => {
  const r = gradeHeaders("set-cookie: session=abc123; Path=/");
  const cookies = check(r, "cookies");
  assert.notEqual(cookies.status, "pass");
  assert.match(cookies.explanation, /session has no Secure/);
  assert.match(cookies.explanation, /HttpOnly/);
  assert.match(cookies.explanation, /SameSite/);
});

test("no cookies in paste is n/a and excluded from the score", () => {
  const r = gradeHeaders(STRONG.replace(/set-cookie:.*\n/, ""));
  assert.equal(check(r, "cookies").status, "na");
  assert.equal(r.grade, "A");
});

test("JSON object input works", () => {
  const r = gradeHeaders(JSON.stringify({
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  }));
  assert.equal(r.ok, true);
  assert.equal(check(r, "nosniff").status, "pass");
  assert.equal(check(r, "referrer").status, "pass");
});

test("plain object input works and duplicates are kept", () => {
  const headers = parseHeaders({ "Set-Cookie": ["a=1; Secure", "b=2; Secure"] });
  assert.equal(headers.get("set-cookie").length, 2);
});

test("parser skips status line and junk, keeps folded values", () => {
  const headers = parseHeaders(
    "HTTP/2 200\nthis is not a header\nx-custom: one\n two\ncontent-type: text/html");
  assert.equal(headers.get("x-custom")[0], "one two");
  assert.equal(headers.has("this is not a header"), false);
});

test("every check carries a fix and the result a disclaimer", () => {
  const r = gradeHeaders("content-type: text/html");
  assert.ok(r.checks.every((c) => c.fix && c.explanation));
  assert.match(r.disclaimer, /never visited/);
  assert.match(r.suggestedHeaders, /Content-Security-Policy/);
});
