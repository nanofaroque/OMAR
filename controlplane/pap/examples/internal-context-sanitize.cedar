// Variant of the demo rule: block, but let the caller retry once with arguments redacted.
@verdict("sanitize")
forbid (principal, action in [Action::"call_tool", Action::"invoke"], resource)
when {
  principal.tags.contains("internal") &&
  ["github"].contains(resource.service)
};
