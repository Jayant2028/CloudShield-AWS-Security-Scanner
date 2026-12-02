export function finding(ruleId, service, resource, title, severity, description, remediation) {
  return { rule_id: ruleId, service, resource, title, severity, description, remediation };
}
