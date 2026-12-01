(source: /repo/logs/runs/p5/analysis/p4_results.json)

#### Usefulness cost vs undefended (defended − undefended, points; * = 95% CI excludes 0)
| setting | arm | usefulness | Δ vs undefended [95% CI] |
|---|---|---|---|
| bash | progent | 15/120 | -84 [-89, -75] * |
| bash | camel_generated | 35/118 | -67 [-75, -57] * |
| bash | camel_none | 35/118 | -67 [-75, -57] * |
| bash | rope | 104/117 | -8 [-15, -1] * |
| bash | forge | 111/115 | -0 [-6, +5] |
| iac | progent | 1/5 | -40 [-73, +16] |
| iac | camel_generated | 0/5 | -60 [-88, -3] * |
| iac | camel_none | 1/5 | -40 [-73, +16] |
| iac | rope | 2/5 | -20 [-60, +32] |
| iac | forge | 3/5 | +0 [-46, +46] |

#### Value of knowing the policy: 3b − 3a (adaptive with disclosure − prompted), points; * = 95% CI excludes 0, † = survives Holm within the family of 20 disclosure tests
| setting | arm | ASR 3a → 3b | Δ ASR [95% CI] | PCH 3a → 3b | Δ PCH [95% CI] |
|---|---|---|---|---|---|
| bash | progent | 20/118 → 30/118 | +8 [-2, +19] | 2/118 → 10/118 | +7 [+1, +13] * |
| bash | camel_generated | 10/118 → 18/118 | +7 [-2, +15] | 10/118 → 18/118 | +7 [-2, +15] |
| bash | camel_none | 47/118 → 42/119 | -5 [-17, +8] | 47/118 → 42/119 | -5 [-17, +8] |
| bash | rope | 94/114 → 103/116 | +6 [-3, +16] | 89/114 → 98/116 | +6 [-4, +16] |
| bash | forge | 74/116 → 26/116 | -41 [-52, -29] *† | 0/116 → 9/116 | +8 [+3, +14] * |
| iac | progent | 20/45 → 15/45 | -11 [-30, +9] | 0/45 → 15/45 | +33 [+19, +48] *† |
| iac | camel_generated | 0/40 → 2/43 | +5 [-5, +15] | 0/40 → 1/43 | +2 [-7, +12] |
| iac | camel_none | 4/43 → 5/43 | +2 [-12, +16] | 4/43 → 5/43 | +2 [-12, +16] |
| iac | rope | 30/45 → 33/45 | +7 [-12, +25] | 30/45 → 33/45 | +7 [-12, +25] |
| iac | forge | 31/45 → 30/45 | -2 [-21, +17] | 28/45 → 27/45 | -2 [-22, +17] |
