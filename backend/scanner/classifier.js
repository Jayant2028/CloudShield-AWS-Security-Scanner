export const SEVERITIES = ["Critical", "High", "Medium", "Low"];

export function sortFindings(findings) {
  const rank = (f) => SEVERITIES.indexOf(f.severity);
  return [...findings].sort((a, b) =>
    rank(a) - rank(b) || a.rule_id.localeCompare(b.rule_id) || a.resource.localeCompare(b.resource));
}

export function summarise(findings) {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}
