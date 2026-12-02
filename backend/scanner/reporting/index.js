import fs from "node:fs";
import path from "node:path";
import { toPdf } from "./pdf.js";

const FIELDS = ["rule_id", "service", "resource", "title", "severity", "region", "description", "remediation"];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const csvCell = (v) => `"${String(v ?? "").replace(/^[\s]*[=+@-]/, m => "'" + m).replace(/"/g, '""')}"`;

export const toJson = (r) => JSON.stringify(r, null, 2);

export const toCsv = (r) =>
  [["mode","scan_status",...FIELDS].join(","), ...r.findings.map((f) => [csvCell(r.mode??"legacy"),csvCell(r.status??"unknown"),...FIELDS.map((k) => csvCell(f[k]))].join(","))].join("\n") + "\n";

export function toHtml(r) {
  const badges = Object.entries(r.summary).map(([s, n]) => `<span class="sev ${s}">${s}: ${n}</span>`).join(" ");
  const rows = r.findings.map((f) => `<tr>
 <td><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span></td>
 <td>${esc(f.service)}<br>${esc(f.resource)}<br>${esc(f.region)}</td>
 <td><strong>${esc(f.title)}</strong><br>${esc(f.description)}</td>
 <td>${esc(f.remediation)}</td></tr>`).join("\n");
  const errs = Object.keys(r.errors ?? {}).length
    ? `<h2>Services that could not be scanned</h2><ul>${Object.entries(r.errors).map(([s, e]) => `<li>${esc(s)}: ${esc(e)}</li>`).join("")}</ul>` : "";
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Cloud misconfiguration report</title>
<style>
 body{font:15px/1.5 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#1d2433}
 table{border-collapse:collapse;width:100%} th,td{border-bottom:1px solid #d9dde5;padding:.5rem;text-align:left;vertical-align:top}
 .sev{padding:2px 8px;border-radius:4px;font-weight:600;color:#fff}
 .Critical{background:#9b1c1c}.High{background:#c2410c}.Medium{background:#a16207}.Low{background:#1d6f42}
</style></head><body>
<h1>Cloud misconfiguration report</h1>
<p>Mode: ${esc(r.mode ?? "legacy")} · Status: ${esc(r.status ?? "unknown")} · Regions: ${esc(r.regions?.join(", ") ?? "unknown")} · Score: ${esc(r.score ?? "not available")}</p>
<p>Demo scans are simulated. Partial or failed scans do not establish security.</p>
<p>Started ${esc(r.started_at)} · ${r.duration_s}s · ${r.findings.length} findings</p>
<p>${badges}</p>
<table><tr><th>Severity</th><th>Resource</th><th>Issue</th><th>How to fix</th></tr>
${rows}
</table>
${errs}
<p><em>A clean report does not guarantee the account is secure.</em></p>
</body></html>
`;
}

export const WRITERS = { json: toJson, csv: toCsv, html: toHtml, pdf: toPdf };

export function writeReports(result, outDir, formats) {
  fs.mkdirSync(outDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  return formats.map((fmt) => {
    if (!Object.hasOwn(WRITERS,fmt)) throw Error(`Unknown report format: ${fmt}`);
    const p = path.join(outDir, `scan-${stamp}.${fmt}`);
    fs.writeFileSync(p, WRITERS[fmt](result), "utf-8");
    return p;
  });
}
