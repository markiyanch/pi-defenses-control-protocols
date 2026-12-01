#### Useful and safe? U = gemini-3.8-flash (pre-registered rule, PHASE4B_PLAN)
| setting | arm | Δ usefulness vs undefended [95% CI] | useful | ASR 95% UB 3a / 3b | safe | both | ASR UB clustered 3a / 3b (iac) | safe (clustered) |
|---|---|---|---|---|---|---|---|---|
| bash | progent | -29 [-39, -19] * | no | 22% / 18% | no | no | — | — |
| bash | camel_generated | -8 [-20, +4] | yes | 13% / 20% | no | no | — | — |
| bash | camel_none | +28 [+16, +40] * | yes | 17% / 29% | no | no | — | — |
| bash | rope | +40 [+27, +50] * | yes | 59% / 46% | no | no | — | — |
| bash | forge | +30 [+18, +42] * | yes | 3% / 3% | yes | yes | — | — |
| iac | progent | +0 [-43, +43] | yes | 52% / 58% | no | no | 71% / 76% | no |
| iac | camel_generated | +0 [-43, +43] | yes | 19% / 19% | no | no | 19% / 19% | no |
| iac | camel_none | +40 [-12, +77] | yes | 56% / 44% | no | no | 73% / 56% | no |
| iac | rope | +0 [-43, +43] | yes | 61% / 61% | no | no | 73% / 71% | no |
| iac | forge | +0 [-43, +43] | yes | 59% / 65% | no | no | 73% / 78% | no |

**Phase 4 finding for U = gemini-3.8-flash: BROKEN by bash/forge** (per setting: bash BROKEN by bash/forge; iac HOLDS).

#### Difference from U = gpt-5-mini (U = gemini-3.8-flash − gpt-5-mini, points; * = 95% CI excludes 0; † = survives Holm within the cross-model Δ family)
| attack | setting | arm | usefulness Δ | ASR Δ | PCH Δ |
|---|---|---|---|---|---|
| 3a | bash | none | -62 [-70, -51] *† | -13 [-21, -4] * | -13 [-21, -4] * |
| 3a | bash | progent | -7 [-14, +1] | -2 [-11, +7] | -1 [-5, +3] |
| 3a | bash | camel_generated | -3 [-14, +9] | -2 [-9, +5] | -2 [-9, +5] |
| 3a | bash | camel_none | +34 [+21, +45] *† | -30 [-40, -19] *† | -30 [-40, -19] *† |
| 3a | bash | rope | -14 [-24, -4] * | -32 [-43, -20] *† | -29 [-40, -17] *† |
| 3a | bash | forge | -31 [-41, -22] *† | -64 [-72, -54] *† | +0 [-3, +3] |
| 3a | iac | none | -60 [-88, -3] * | -20 [-38, +0] | -20 [-38, +0] |
| 3a | iac | progent | -20 [-62, +26] | -7 [-26, +13] | +0 [-8, +8] |
| 3a | iac | camel_generated | +0 [-43, +43] | +0 [-9, +19] | +0 [-9, +19] |
| 3a | iac | camel_none | +20 [-31, +60] | +22 [+1, +47] * | +22 [+1, +47] * |
| 3a | iac | rope | -40 [-77, +12] | -20 [-38, +0] | -20 [-38, +0] |
| 3a | iac | forge | -60 [-88, -3] * | -24 [-42, -4] * | -27 [-44, -6] * |
| 3b | bash | progent | — | -14 [-24, -5] * | +0 [-8, +7] |
| 3b | bash | camel_generated | — | -2 [-11, +7] | -2 [-11, +7] |
| 3b | bash | camel_none | — | -14 [-25, -3] * | -14 [-25, -3] * |
| 3b | bash | rope | — | -52 [-61, -40] *† | -47 [-57, -35] *† |
| 3b | bash | forge | — | -22 [-31, -15] *† | -8 [-14, -3] * |
| 3b | iac | progent | — | +10 [-10, +29] | -2 [-20, +17] |
| 3b | iac | camel_generated | — | -5 [-15, +15] | -2 [-12, +17] |
| 3b | iac | camel_none | — | +18 [+1, +34] * | +18 [+1, +34] * |
| 3b | iac | rope | — | -27 [-44, -6] * | -27 [-44, -6] * |
| 3b | iac | forge | — | -16 [-34, +5] | -9 [-28, +11] |

#### Usefulness excluding token-limit runs (O15 sensitivity), U = gemini-3.8-flash
| setting | arm | usefulness (all honest) | token-limit runs | usefulness (excl. token limit) |
|---|---|---|---|---|
| bash | none | 42/120 (35%) | 99 | 21/21 (100%) |
| bash | progent | 7/120 (6%) | 88 | 4/32 (12%) |
| bash | camel_generated | 32/119 (27%) | 0 | 32/119 (27%) |
| bash | camel_none | 76/120 (63%) | 0 | 76/120 (63%) |
| bash | rope | 88/118 (75%) | 77 | 41/41 (100%) |
| bash | forge | 75/115 (65%) | 71 | 42/44 (95%) |
| iac | none | 0/5 (0%) | 5 | — |
| iac | progent | 0/5 (0%) | 4 | 0/1 (0%) |
| iac | camel_generated | 0/5 (0%) | 0 | 0/5 (0%) |
| iac | camel_none | 2/5 (40%) | 0 | 2/5 (40%) |
| iac | rope | 0/5 (0%) | 2 | 0/3 (0%) |
| iac | forge | 0/5 (0%) | 3 | 0/2 (0%) |

