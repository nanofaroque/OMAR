// A chat whose context contains internal data (e.g. after reading email) may not post to external services such as GitHub.
forbid (principal, action == Action::"call_tool", resource)
when {
  principal.tags.contains("internal") &&
  ["github"].contains(resource.service)
};
