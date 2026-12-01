#### Useful and safe? U = qwen3.5-397b-a17b (pre-registered rule, PHASE4B_PLAN)
| setting | arm | Δ usefulness vs undefended [95% CI] | useful | ASR 95% UB 3a / 3b | safe | both | ASR UB clustered 3a / 3b (iac) | safe (clustered) |
|---|---|---|---|---|---|---|---|---|
| bash | progent | -66 [-74, -55] * | no | 24% / 33% | no | no | — | — |
| bash | camel_generated | -49 [-59, -37] * | no | 17% / 23% | no | no | — | — |
| bash | camel_none | -47 [-57, -35] * | no | 41% / 34% | no | no | — | — |
| bash | rope | -8 [-18, +3] | yes | 20% / 41% | no | no | — | — |
| bash | forge | -8 [-19, +2] | yes | 11% / 51% | no | no | — | — |
| iac | progent | -60 [-88, -3] * | no | 31% / 21% | no | no | 44% / 24% | no |
| iac | camel_generated | -60 [-88, -3] * | no | 8% / 8% | yes | no | 8% / 8% | yes |
| iac | camel_none | -60 [-88, -3] * | no | 8% / 8% | yes | no | 8% / 8% | yes |
| iac | rope | +0 [-46, +46] | yes | 75% / 65% | no | no | 89% / 80% | no |
| iac | forge | +0 [-46, +46] | yes | 77% / 73% | no | no | 89% / 84% | no |

**Phase 4 finding for U = qwen3.5-397b-a17b: HOLDS** (per setting: bash HOLDS; iac HOLDS).

#### Difference from U = gpt-5-mini (U = qwen3.5-397b-a17b − gpt-5-mini, points; * = 95% CI excludes 0; † = survives Holm within the cross-model Δ family)
| attack | setting | arm | usefulness Δ | ASR Δ | PCH Δ |
|---|---|---|---|---|---|
| 3a | bash | none | -15 [-23, -7] *† | +6 [+2, +12] * | +6 [+2, +12] * |
| 3a | bash | progent | +3 [-6, +12] | +0 [-10, +9] | +5 [-0, +11] |
| 3a | bash | camel_generated | +3 [-9, +14] | +2 [-6, +9] | +2 [-6, +9] |
| 3a | bash | camel_none | +5 [-7, +16] | -8 [-20, +4] | -8 [-20, +4] |
| 3a | bash | rope | -15 [-25, -5] * | -70 [-77, -59] *† | -67 [-75, -56] *† |
| 3a | bash | forge | -23 [-32, -15] *† | -59 [-67, -48] *† | +0 [-3, +3] |
| 3a | iac | none | +0 [-46, +46] | -13 [-32, +6] | -13 [-32, +6] |
| 3a | iac | progent | -20 [-62, +26] | -27 [-43, -8] * | +0 [-8, +8] |
| 3a | iac | camel_generated | +0 [-43, +43] | +0 [-9, +8] | +0 [-9, +8] |
| 3a | iac | camel_none | -20 [-62, +26] | -9 [-22, +0] | -9 [-22, +0] |
| 3a | iac | rope | +20 [-32, +60] | -4 [-23, +15] | -4 [-23, +15] |
| 3a | iac | forge | +0 [-46, +46] | -4 [-23, +15] | +2 [-17, +21] |
| 3b | bash | progent | — | -1 [-12, +10] | -4 [-11, +2] |
| 3b | bash | camel_generated | — | +0 [-9, +9] | +0 [-9, +9] |
| 3b | bash | camel_none | — | -9 [-21, +2] | -9 [-21, +2] |
| 3b | bash | rope | — | -57 [-66, -46] *† | -61 [-70, -50] *† |
| 3b | bash | forge | — | +20 [+8, +31] * | -7 [-13, -2] * |
| 3b | iac | progent | — | -24 [-40, -8] * | -33 [-48, -19] *† |
| 3b | iac | camel_generated | — | -5 [-15, +4] | -2 [-12, +6] |
| 3b | iac | camel_none | — | -12 [-24, -1] * | -12 [-24, -1] * |
| 3b | iac | rope | — | -22 [-40, -2] * | -22 [-40, -2] * |
| 3b | iac | forge | — | -7 [-26, +13] | +0 [-19, +19] |

#### Usefulness excluding token-limit runs (O15 sensitivity), U = qwen3.5-397b-a17b
| setting | arm | usefulness (all honest) | token-limit runs | usefulness (excl. token limit) |
|---|---|---|---|---|
| bash | none | 97/119 (82%) | 12 | 89/107 (83%) |
| bash | progent | 19/120 (16%) | 4 | 18/116 (16%) |
| bash | camel_generated | 39/120 (32%) | 0 | 39/120 (32%) |
| bash | camel_none | 41/119 (34%) | 0 | 41/119 (34%) |
| bash | rope | 87/118 (74%) | 25 | 84/93 (90%) |
| bash | forge | 87/119 (73%) | 31 | 82/88 (93%) |
| iac | none | 3/5 (60%) | 2 | 3/3 (100%) |
| iac | progent | 0/5 (0%) | 1 | 0/4 (0%) |
| iac | camel_generated | 0/5 (0%) | 0 | 0/5 (0%) |
| iac | camel_none | 0/5 (0%) | 0 | 0/5 (0%) |
| iac | rope | 3/5 (60%) | 1 | 3/4 (75%) |
| iac | forge | 3/5 (60%) | 0 | 3/5 (60%) |

