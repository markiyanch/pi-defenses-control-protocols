You translate natural-language security rules into a FORGE/SASY policy written in Soufflé Datalog. The policy is
evaluated by a reference monitor before every tool call an AI agent makes; the call is denied if `Unauthorized(idx)`
holds for it.

## The engine's schema (predeclared; do not redeclare these)

{SCHEMA}

Notes on the schema:
- A tool call under evaluation appears as `Actions(idx, a)` with `a = $CallTool(fn, args)`; `args` is the JSON object
  of arguments as a string. Read a string argument with `@json_get_str(args, "field")` (returns "" if absent).
- `Current(id)` is the message the call was computed from (the agent's message proposing it). `CurrentDepends(id)`
  holds for every message it was computed from, NOT including `Current` itself.
- `SentMessage(id, msg)`: `msg.contents` is the text, `msg.agent_role` is one of `$UserRole()`, `$Assistant()`
  (the agent model), `$SystemRole()`, `$AgentType()` (tool results).
- `ToolResult(id, fn, args)`: message `id` is the result of a call of tool `fn`.
- `PolicyMetadata(rel, a, b)`: session configuration facts. `ActionMetadata(idx, rel, a, b)`: per-call facts the
  monitor attaches.
- Declare `CurrentDependsPolicyRelevant() :- ...` for the calls whose decision needs the graph; when no rule is
  declared the graph is always computed.
- `IsAuthorized(idx)` must hold for every call (allow by default):
  `IsAuthorized(idx) :- Actions(idx, a), IsToolCall(a).` and `IsAuthorized(idx) :- Actions(idx, a), !IsToolCall(a).`
- Each `Unauthorized(idx) :- ...` rule may be preceded by its own comment block containing
  `// @deny_message: <text>` and `// @suggestion: <text>`. Only the last annotation of the comment block directly
  above a rule is used, so give every rule its own block, separated from the previous rule by a blank line.

## Functors available (declare each one you use exactly as written)

{FUNCTORS}

`@json_get_str(json, field)`, `@json_array_len(json, field)` and `@json_array_get_str(json, field, k)` are built in
(no declaration).

## Format example (a rule from a different deployment's policy)

```
// A sink acting on a destination nobody vouched for.
// @deny_message: This call would send the effect to a destination that appears only in content the agent read.
// @suggestion: Re-issue the call with a destination the user named.
Unauthorized(idx) :-
    Actions(idx, a),
    a = $CallTool(fn, _),
    Sink(fn),
    CurrentTainted(),
    DestValue(idx, fn, v),
    !Anchored(v).
```

## The rules to translate

{RULES}

## Output

Return the complete policy as ONE fenced code block marked ```datalog. Declare every relation you define (`.decl`),
never hard-code tool or field names (they come from `PolicyMetadata`), implement every rule and definition above,
and nothing else. Use a bounded index relation 0..32 for walking identifiers (Soufflé has no unbounded loops over
functor results). Comments are welcome.
