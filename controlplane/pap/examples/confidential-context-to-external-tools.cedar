// A chat that has seen highly-confidential data may not post to external services; one redacted retry is allowed.
@verdict("sanitize")
forbid (principal, action in [Action::"call_tool", Action::"invoke"], resource)
when {
  principal.tags.contains("highly-confidential") &&
  ["github"].contains(resource.service)
};
