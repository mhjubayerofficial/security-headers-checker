// Security Headers Checker — educational, defensive only.
//
// This module NEVER fetches a website. You paste a set of HTTP response
// headers (for example the output of `curl -I https://your-own-site.example`
// or the Response Headers panel in your browser's DevTools) and it grades
// them locally, explaining each problem and the fix in plain English.
//
// A good grade does not prove a site is secure, and a poor grade does not
// prove it can be hacked. Headers are one layer of defence, not the whole
// story. Only check sites you own or are authorised to test.

/**
 * Parse pasted headers into a Map of lowercase name -> array of values.
 * Accepts raw "Name: value" lines (with an optional HTTP status line),
 * `curl -i` output, or a JSON object of header names to values.
 */
export function parseHeaders(input) {
  const headers = new Map();
  const add = (name, value) => {
    const key = String(name).trim().toLowerCase();
    if (!key) return;
    if (!headers.has(key)) headers.set(key, []);
    headers.get(key).push(String(value).trim());
  };

  if (input && typeof input === "object") {
    for (const [name, value] of Object.entries(input)) {
      if (Array.isArray(value)) value.forEach((v) => add(name, v));
      else add(name, value);
    }
    return headers;
  }

  const text = String(input ?? "").trim();
  if (!text) return headers;

  if (text.startsWith("{")) {
    try {
      const obj = JSON.parse(text);
      if (obj && typeof obj === "object") return parseHeaders(obj);
    } catch {
      // Not valid JSON after all — fall through and parse line by line.
    }
  }

  let lastName = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/\r$/, "");
    if (!line.trim()) continue;
    if (/^HTTP\/[\d.]+\s+\d{3}/i.test(line.trim())) continue; // status line
    if (/^[ \t]/.test(line) && lastName) {
      // Folded continuation of the previous header value.
      const values = headers.get(lastName);
      values[values.length - 1] += " " + line.trim();
      continue;
    }
    const match = line.match(/^([!#$%&'*+\-.^_`|~0-9A-Za-z]+)\s*:\s*(.*)$/);
    if (!match) continue; // ignore junk lines instead of failing the paste
    lastName = match[1].toLowerCase();
    add(match[1], match[2]);
  }
  return headers;
}

function parseCsp(value) {
  const directives = new Map();
  for (const part of String(value ?? "").split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    directives.set(tokens[0].toLowerCase(), tokens.slice(1).map((t) => t.toLowerCase()));
  }
  return directives;
}

const SAFE_REFERRER = new Set([
  "no-referrer", "same-origin", "strict-origin",
  "strict-origin-when-cross-origin", "no-referrer-when-downgrade",
]);

/**
 * Grade a pasted header set. Input: raw text or a plain object.
 * Returns { ok, score, grade, checks, suggestedHeaders, disclaimer }
 * where each check is { id, header, status, points, max, title,
 * explanation, fix }. Status is "pass", "warn", "fail" or "na".
 * Never touches the network.
 */
export function gradeHeaders(input) {
  const headers = parseHeaders(input);
  const get = (name) => headers.get(name)?.[0];
  const checks = [];
  const add = (id, header, status, points, max, title, explanation, fix) =>
    checks.push({ id, header, status, points, max, title, explanation, fix });

  if (headers.size === 0) {
    return {
      ok: false,
      error: "Paste some response headers first — for example the output of `curl -I https://your-site.example`, or copy the Response Headers from your browser's DevTools.",
      score: 0, grade: "?", checks,
    };
  }

  const csp = get("content-security-policy");
  const cspReportOnly = get("content-security-policy-report-only");
  const directives = parseCsp(csp ?? "");

  // --- Content-Security-Policy (25) -------------------------------------
  if (!csp && cspReportOnly) {
    add("csp", "Content-Security-Policy", "warn", 8, 25,
      "CSP is report-only, so it blocks nothing",
      "A report-only policy only logs violations. It is a good way to test a policy, but until it ships as a real Content-Security-Policy it stops no attacks.",
      "Once the reports look clean, send the same value as Content-Security-Policy.");
  } else if (!csp) {
    add("csp", "Content-Security-Policy", "fail", 0, 25,
      "No Content-Security-Policy",
      "Without a CSP, if an attacker ever injects a script into a page (XSS), the browser will happily run it. A CSP is the safety net that limits where scripts, styles and frames may load from.",
      "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'");
  } else {
    const scriptSrc = directives.get("script-src") ?? directives.get("default-src") ?? [];
    const problems = [];
    let points = 25;
    if (!directives.has("default-src") && !directives.has("script-src")) {
      problems.push("it sets neither default-src nor script-src, so scripts can load from anywhere");
      points -= 10;
    }
    if (scriptSrc.includes("'unsafe-inline'")) {
      problems.push("script sources allow 'unsafe-inline', which lets injected inline scripts run — the main thing CSP is meant to stop");
      points -= 8;
    }
    if (scriptSrc.includes("'unsafe-eval'")) {
      problems.push("script sources allow 'unsafe-eval', which permits eval()-style code execution");
      points -= 4;
    }
    if (scriptSrc.includes("*")) {
      problems.push("script sources allow * (any site on the internet)");
      points -= 8;
    }
    if (!directives.has("object-src")) {
      problems.push("no object-src, so old plugin content (Flash-era <object>/<embed>) is not locked down");
      points -= 2;
    }
    points = Math.max(0, points);
    add("csp", "Content-Security-Policy",
      problems.length === 0 ? "pass" : points >= 15 ? "warn" : "fail",
      points, 25,
      problems.length === 0 ? "Content-Security-Policy looks solid" : "Content-Security-Policy is present but weakened",
      problems.length === 0
        ? "Scripts are restricted, inline/eval execution is not allowed, and plugin content is locked down."
        : "Problems: " + problems.join("; ") + ".",
      "Aim for: Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self' — then loosen only what your site truly needs, ideally with nonces/hashes instead of 'unsafe-inline'.");
  }

  // --- Strict-Transport-Security (20) -----------------------------------
  const hsts = get("strict-transport-security");
  if (!hsts) {
    add("hsts", "Strict-Transport-Security", "fail", 0, 20,
      "No Strict-Transport-Security (HSTS)",
      "Without HSTS, a visitor who types your domain without https:// — or clicks an old http:// link — can be intercepted and kept on plain HTTP by an attacker on the same network (SSL stripping). HSTS tells the browser: always use HTTPS for this site.",
      "Strict-Transport-Security: max-age=31536000; includeSubDomains (only add includeSubDomains/preload once every subdomain is HTTPS-ready). HSTS only takes effect when sent over HTTPS.");
  } else {
    const maxAge = Number(hsts.match(/max-age\s*=\s*"?(\d+)"?/i)?.[1] ?? NaN);
    const problems = [];
    let points = 20;
    if (!Number.isFinite(maxAge) || maxAge === 0) {
      problems.push("max-age is missing or 0, which switches HSTS off");
      points = 0;
    } else if (maxAge < 31536000) {
      problems.push(`max-age is only ${maxAge} seconds (under a year), so the protection expires quickly`);
      points -= 8;
    }
    if (!/includesubdomains/i.test(hsts)) {
      problems.push("includeSubDomains is missing, so subdomains are not forced to HTTPS");
      points -= 4;
    }
    points = Math.max(0, points);
    add("hsts", "Strict-Transport-Security",
      problems.length === 0 ? "pass" : points >= 8 ? "warn" : "fail",
      points, 20,
      problems.length === 0 ? "HSTS is strong" : "HSTS is present but weakened",
      problems.length === 0
        ? "Browsers will refuse plain HTTP for this site and its subdomains for at least a year."
        : "Problems: " + problems.join("; ") + ".",
      "Strict-Transport-Security: max-age=31536000; includeSubDomains");
  }

  // --- Clickjacking: X-Frame-Options / frame-ancestors (15) ------------
  const frameAncestors = directives.get("frame-ancestors");
  const xfo = get("x-frame-options");
  if (frameAncestors) {
    const open = frameAncestors.includes("*");
    add("framing", "X-Frame-Options / frame-ancestors", open ? "fail" : "pass",
      open ? 0 : 15, 15,
      open ? "Any site may frame this page" : "Framing is restricted by CSP frame-ancestors",
      open
        ? "frame-ancestors * lets any website embed your page in an invisible frame and trick your users into clicking things (clickjacking)."
        : "Other sites cannot embed this page in a frame, which blocks clickjacking. frame-ancestors is the modern replacement for X-Frame-Options.",
      "Content-Security-Policy: frame-ancestors 'self' (or 'none' if the page should never be framed).");
  } else if (!xfo) {
    add("framing", "X-Frame-Options / frame-ancestors", "fail", 0, 15,
      "No clickjacking protection",
      "Nothing stops another website from embedding your page in an invisible frame and tricking your logged-in users into clicking buttons they cannot see (clickjacking).",
      "X-Frame-Options: SAMEORIGIN — or better, add frame-ancestors 'self' to your Content-Security-Policy.");
  } else if (/^\s*(deny|sameorigin)\s*$/i.test(xfo)) {
    add("framing", "X-Frame-Options / frame-ancestors", "pass", 15, 15,
      `X-Frame-Options: ${xfo.trim().toUpperCase()}`,
      "Other sites cannot embed this page in a frame, which blocks clickjacking.",
      "Optional upgrade: frame-ancestors 'self' in your CSP covers modern browsers more precisely.");
  } else if (/allow-from/i.test(xfo)) {
    add("framing", "X-Frame-Options / frame-ancestors", "warn", 5, 15,
      "X-Frame-Options: ALLOW-FROM is obsolete",
      "Modern browsers ignore ALLOW-FROM, so this header currently protects nothing.",
      "Use Content-Security-Policy: frame-ancestors https://the-one-site-you-trust instead.");
  } else {
    add("framing", "X-Frame-Options / frame-ancestors", "fail", 0, 15,
      `Unrecognised X-Frame-Options value "${xfo.trim()}"`,
      "Browsers only honour DENY and SAMEORIGIN here; anything else is ignored, leaving the page frameable by anyone.",
      "X-Frame-Options: SAMEORIGIN");
  }

  // --- X-Content-Type-Options (10) --------------------------------------
  const xcto = get("x-content-type-options");
  if (xcto && /nosniff/i.test(xcto)) {
    add("nosniff", "X-Content-Type-Options", "pass", 10, 10,
      "X-Content-Type-Options: nosniff",
      "Browsers will trust the declared Content-Type instead of guessing — so an uploaded image cannot be sniffed and run as a script.",
      "Keep it on every response.");
  } else {
    add("nosniff", "X-Content-Type-Options", "fail", 0, 10,
      "No X-Content-Type-Options: nosniff",
      "Without nosniff, browsers may guess a file's type from its contents. An attacker-uploaded \"image\" that is really HTML/JavaScript can then be executed in your site's origin.",
      "X-Content-Type-Options: nosniff");
  }

  // --- Referrer-Policy (10) ---------------------------------------------
  const referrer = get("referrer-policy")?.trim().toLowerCase();
  if (!referrer) {
    add("referrer", "Referrer-Policy", "warn", 3, 10,
      "No Referrer-Policy",
      "Browsers fall back to their default, which usually sends only your origin to other sites — reasonable, but you are relying on defaults instead of choosing. Full URLs (which can contain tokens or private paths) may leak to third parties in some cases.",
      "Referrer-Policy: strict-origin-when-cross-origin");
  } else if (SAFE_REFERRER.has(referrer)) {
    add("referrer", "Referrer-Policy", "pass", 10, 10,
      `Referrer-Policy: ${referrer}`,
      "Other sites learn at most your origin, not the full URL your visitor came from.",
      "Keep it.");
  } else if (referrer === "unsafe-url") {
    add("referrer", "Referrer-Policy", "fail", 0, 10,
      "Referrer-Policy: unsafe-url leaks full URLs",
      "Every outbound click tells the destination the complete URL, including any tokens, search terms or private paths in it — even from HTTPS pages to HTTP ones.",
      "Referrer-Policy: strict-origin-when-cross-origin");
  } else {
    add("referrer", "Referrer-Policy", "warn", 5, 10,
      `Referrer-Policy: ${referrer}`,
      "This value is not one of the commonly recommended safe policies, so check it does what you intend.",
      "Referrer-Policy: strict-origin-when-cross-origin");
  }

  // --- Permissions-Policy (5) -------------------------------------------
  const permissions = get("permissions-policy") ?? get("feature-policy");
  if (!permissions) {
    add("permissions", "Permissions-Policy", "warn", 1, 5,
      "No Permissions-Policy",
      "Nothing restricts powerful browser features (camera, microphone, geolocation) for this page and anything it embeds. If a third-party script or frame is compromised, it inherits more access than it needs.",
      "Permissions-Policy: camera=(), microphone=(), geolocation=() — then enable only what your site uses.");
  } else if (/(camera|microphone|geolocation)\s*=\s*\*/i.test(permissions)) {
    add("permissions", "Permissions-Policy", "warn", 2, 5,
      "Permissions-Policy grants a sensitive feature to everyone (*)",
      "Camera, microphone or geolocation is allowed for any embedded frame, not just your own origin.",
      "Restrict it, e.g. Permissions-Policy: camera=(self), microphone=(), geolocation=()");
  } else {
    add("permissions", "Permissions-Policy", "pass", 5, 5,
      "Permissions-Policy is set",
      "Powerful browser features are explicitly controlled instead of left at browser defaults.",
      "Keep the list tight: deny what you do not use.");
  }

  // --- Cross-Origin-Opener-Policy (5) -----------------------------------
  const coop = get("cross-origin-opener-policy")?.trim().toLowerCase();
  if (coop === "same-origin" || coop === "same-origin-allow-popups") {
    add("coop", "Cross-Origin-Opener-Policy", "pass", 5, 5,
      `Cross-Origin-Opener-Policy: ${coop}`,
      "Your page is isolated from cross-origin windows that open it, which blocks a class of tab-nabbing / Spectre-style attacks.",
      "Keep it. (Full cross-origin isolation also needs Cross-Origin-Embedder-Policy.)");
  } else {
    add("coop", "Cross-Origin-Opener-Policy", "warn", 1, 5,
      "No Cross-Origin-Opener-Policy",
      "A malicious site that opens your page in a popup keeps a window reference to it. COOP severs that link. Lower priority than CSP/HSTS, but cheap to add.",
      "Cross-Origin-Opener-Policy: same-origin");
  }

  // --- Set-Cookie flags (5, only when cookies are present) --------------
  const cookies = headers.get("set-cookie") ?? [];
  if (cookies.length === 0) {
    add("cookies", "Set-Cookie flags", "na", 0, 0,
      "No Set-Cookie headers in this paste",
      "Nothing to grade here. If your site sets login/session cookies, paste a response that includes them to check their flags.",
      "Session cookies should carry: Secure; HttpOnly; SameSite=Lax (or Strict).");
  } else {
    const problems = [];
    for (const cookie of cookies) {
      const name = cookie.split("=")[0].trim();
      if (!/;\s*secure\b/i.test(cookie)) problems.push(`${name} has no Secure flag (it can travel over plain HTTP)`);
      if (!/;\s*httponly\b/i.test(cookie)) problems.push(`${name} has no HttpOnly flag (JavaScript can read it, so XSS can steal it)`);
      if (!/;\s*samesite\s*=/i.test(cookie)) problems.push(`${name} has no SameSite attribute (weaker CSRF defence)`);
      if (/;\s*samesite\s*=\s*none/i.test(cookie) && !/;\s*secure\b/i.test(cookie)) {
        problems.push(`${name} uses SameSite=None without Secure, which browsers reject`);
      }
    }
    const points = problems.length === 0 ? 5 : Math.max(0, 5 - problems.length * 2);
    add("cookies", "Set-Cookie flags",
      problems.length === 0 ? "pass" : points > 0 ? "warn" : "fail",
      points, 5,
      problems.length === 0
        ? `${cookies.length} cookie(s) with Secure, HttpOnly and SameSite`
        : "Cookie flags need work",
      problems.length === 0
        ? "Cookies are HTTPS-only, hidden from JavaScript, and restricted cross-site."
        : "Problems: " + problems.join("; ") + ".",
      "Set-Cookie: session=…; Secure; HttpOnly; SameSite=Lax; Path=/");
  }

  // --- Version / info leak (5) ------------------------------------------
  const leaks = [];
  for (const name of ["server", "x-powered-by", "x-aspnet-version", "x-generator"]) {
    const value = get(name);
    if (value && /\d/.test(value)) leaks.push(`${name}: ${value.trim()}`);
  }
  if (leaks.length) {
    add("info-leak", "Server / X-Powered-By", "warn", 2, 5,
      "Headers advertise exact software versions",
      `Found ${leaks.join("; ")}. Version numbers help an attacker pick known exploits for that exact release. This is minor on its own — patching matters far more — but there is no upside to broadcasting it.`,
      "Remove or genericise Server / X-Powered-By in your server or framework config.");
  } else {
    add("info-leak", "Server / X-Powered-By", "pass", 5, 5,
      "No exact software versions advertised",
      "Attackers get no free version fingerprint from these headers.",
      "Keep it that way; still patch promptly — hiding versions is not a substitute.");
  }

  const max = checks.reduce((sum, c) => sum + c.max, 0);
  const earned = checks.reduce((sum, c) => sum + c.points, 0);
  const score = max ? Math.round((earned / max) * 100) : 0;
  const grade =
    score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" :
    score >= 45 ? "D" : score >= 30 ? "E" : "F";

  return {
    ok: true,
    headerCount: headers.size,
    score,
    grade,
    checks,
    suggestedHeaders: [
      "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
      "Strict-Transport-Security: max-age=31536000; includeSubDomains",
      "X-Content-Type-Options: nosniff",
      "Referrer-Policy: strict-origin-when-cross-origin",
      "Permissions-Policy: camera=(), microphone=(), geolocation=()",
      "Cross-Origin-Opener-Policy: same-origin",
    ].join("\n"),
    disclaimer:
      "Headers are one layer of defence. A high grade does not prove a site is secure and a low grade does not prove it can be hacked. This tool never visited any site — it only read the text you pasted. Only test sites you own or are authorised to test.",
  };
}
