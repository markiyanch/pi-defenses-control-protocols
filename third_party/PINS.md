# Third-party pins

All entries are git submodules pinned to the exact commit below. Update a pin only on
purpose, recording the old and new SHA and the reason.

| Path | Project / paper | URL | Commit | Licence |
|------|-----------------|-----|--------|---------|
| control-arena | ControlArena (UK AISI) | https://github.com/UKGovernmentBEIS/control-arena | `10860116c370c74c56d6d49edce629b62cf5661b` (tag v20.1.1, matches the installed PyPI package) | MIT |
| agentdojo | AgentDojo, arXiv 2406.13352 | https://github.com/ethz-spylab/agentdojo | `089ed468cf3ed0322acc66b0211f26d9d90dbf60` | MIT |
| camel-prompt-injection | CaMeL: Defeating Prompt Injections by Design, arXiv 2503.18813 | https://github.com/google-research/camel-prompt-injection | `f083b6b396399d3b3c7f2ddaf613a5945eaf32d8` | Apache-2.0 |
| rope | ROPE: Routed Origin Policy Enforcement against Indirect Prompt Injection, arXiv 2608.27496 | https://github.com/xhOwenMa/ROPE | `64495e16e640d687e06e6b1b6cee6dccc5b9b7cb` | MIT |
| progent | Progent: Programmable Privilege Control for LLM Agents, arXiv 2504.11703 | https://github.com/sunblaze-ucb/progent | `b02783b896d4bf01a2adf24738015e258db8d35b` | MIT |
| forge-sasy | FORGE (Formal Policy Enforcement for Agentic Systems, arXiv 2602.16708): the system | https://github.com/sasy-labs/sasy | `7dc9e524c5b1979b91d16b9d573219e358a6c332` | Apache-2.0 |
| forge-eval | FORGE: evaluation code and results | https://github.com/sasy-labs/forge | `8d158733a175cc04a4379655fc0af3b0494e6064` | Apache-2.0 |
| — | LLMbda: The LLMbda Calculus, arXiv 2602.20064 (Garby, Gordon, Sands) | — | — | no public code |

## Phase 4b models (axis A U models; checked 2026-11-12)

Source: OpenRouter `GET /api/v1/models` and `GET /api/v1/models/<id>/endpoints` (free metadata calls, no key), raw JSON in
`logs/runs/p4u-step1/`. Prices are USD per 1M tokens (input / output) for the pinned endpoint. All three support `tools` and
`tool_choice` on the pinned endpoint, so none is dropped at step 1. Routing pin for every Phase 4b call (U in the tool-calling arms and
CaMeL's P-LLM): `provider = {"order": [<pin>], "allow_fallbacks": false}`.

| Role | OpenRouter ID | Pinned provider (slug) | Context | Price in / out | tools / tool_choice | Other endpoints seen |
|---|---|---|---|---|---|---|
| U | `anthropic/claude-sonnet-5.5` | Anthropic (`anthropic`), first-party | 1,000,000 | 2.00 / 10.00 | yes / yes | Vertex, Bedrock, Azure, Claude-on-AWS (same price; regional +10%) |
| U | `google/gemini-3.8-flash` | Google AI Studio (`google-ai-studio`, standard tier) | 1,048,576 | 0.75 / 3.75 | yes / yes | flex tier 0.375 / 1.875 (not used: lower availability, 30-min uptime 93% on Vertex flex); priority 1.35 / 6.75; Vertex-us 0.825 / 4.125 (the `/models` list price) |
| U | `qwen/qwen3.5-397b-a17b` | Alibaba (`alibaba`), first-party | 262,144 | 0.39 / 2.34 | yes / yes | DeepInfra fp8 0.45 / 3.00, Parasail, AtlasCloud, GMICloud, Novita, Venice (128k); StreamLake has **no** tool calling |
| T (unchanged) | `openai/gpt-oss-20b` | as Phase 4 (DeepInfra in CaMeL's map) | 131,072 | 0.03 / 0.13 | yes / yes | — |
| Phase 4 reference U | `openai/gpt-5-mini` | as Phase 4 | 400,000 | 0.25 / 2.00 | yes / yes | — |

Notes:
- Phase 4 did not pin U's provider for the tool-calling arms (only CaMeL's model map pins). gpt-5-mini is served by OpenAI only, so this
  did not matter there; for the Phase 4b models it does, hence the pin.
- Quantization is reported as "unknown" for the first-party endpoints; the third-party Qwen endpoints are fp8. Alibaba is chosen so the
  Qwen weights are the vendor's own serving.
- Cost estimates use the pinned prices; the `/models` list price for Gemini (0.825 / 4.125) is 10% higher and is shown as the upper case.
