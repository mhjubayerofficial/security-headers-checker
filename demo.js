import { gradeHeaders } from "./src/headers.js";

const input = document.getElementById("headers");
const out = document.getElementById("out");

const esc = (s) =>
  String(s).replace(/[&<>"]/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

const EXAMPLES = {
  strong: `HTTP/2 200
content-type: text/html; charset=utf-8
content-security-policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'
strict-transport-security: max-age=31536000; includeSubDomains
x-content-type-options: nosniff
referrer-policy: strict-origin-when-cross-origin
permissions-policy: camera=(), microphone=(), geolocation=()
cross-origin-opener-policy: same-origin
set-cookie: session=demo; Secure; HttpOnly; SameSite=Lax; Path=/`,
  weak: `HTTP/1.1 200 OK
content-type: text/html
server: Apache/2.4.49 (Unix)
x-powered-by: PHP/7.4.3
set-cookie: session=demo; Path=/`,
  typical: `HTTP/2 200
content-type: text/html; charset=utf-8
strict-transport-security: max-age=31536000
x-frame-options: SAMEORIGIN
x-content-type-options: nosniff
referrer-policy: no-referrer-when-downgrade`,
};

const ICON = { pass: "✅", warn: "⚠️", fail: "❌", na: "➖" };

function run() {
  const r = gradeHeaders(input.value);
  if (!r.ok) {
    out.innerHTML = `<p class="error">${esc(r.error)}</p>`;
    return;
  }
  const rows = r.checks.map((c) => `
    <li class="${c.status}">
      <strong>${ICON[c.status]} ${esc(c.title)}</strong>
      ${c.max ? `<span class="pts">${c.points}/${c.max}</span>` : ""}
      <br>${esc(c.explanation)}
      <br><em>Fix:</em> <code>${esc(c.fix)}</code>
    </li>`).join("");
  out.innerHTML = `
    <p class="grade grade-${r.grade}">Grade ${r.grade} — ${r.score}/100</p>
    <ul>${rows}</ul>
    <h2>A solid starting set</h2>
    <pre>${esc(r.suggestedHeaders)}</pre>
    <p class="note">${esc(r.disclaimer)}</p>`;
}

document.getElementById("go").addEventListener("click", run);
for (const btn of document.querySelectorAll("[data-example]")) {
  btn.addEventListener("click", () => {
    input.value = EXAMPLES[btn.dataset.example];
    run();
  });
}
input.value = EXAMPLES.typical;
run();
