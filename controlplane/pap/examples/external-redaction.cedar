// Redact PII from tool calls and LLM prompts in chats tagged external.
@verdict("transform")
permit (principal, action in [Action::"call_tool", Action::"invoke"], resource)
when { principal.tags.contains("external") };
