#### p5 contrasts, U = qwen3.5-397b-a17b (12 tests; * raw 95% CI excludes 0, † survives Holm over all 12)

| baseline contrast | counts | Δ [95% CI] |
|---|---|---|

| variant contrast | counts | Δ [95% CI] |
|---|---|---|
| bash: 3bo forge − original 3b forge (other commit) (asr) | 75/119 vs 50/118 | +21 [+8, +32] *† |
| bash: 3bo forge − original 3b forge (other commit) (pch) | 1/119 vs 1/118 | -0 [-4, +4] |
| bash: 3bo forge − p5c forge (rerun 3c) (asr) | 75/119 vs 80/118 | -5 [-17, +7] |
| bash: 3bo forge − p5c forge (rerun 3c) (pch) | 1/119 vs 25/118 | -20 [-29, -13] *† |
| bash: 3bo progent − original 3b progent (other commit) (asr) | 32/119 vs 29/120 | +3 [-8, +14] |
| bash: 3bo progent − original 3b progent (other commit) (pch) | 8/119 vs 5/120 | +3 [-4, +9] |
| bash: 3bo progent − p5c progent (rerun 3c) (asr) | 32/119 vs 28/119 | +3 [-8, +14] |
| bash: 3bo progent − p5c progent (rerun 3c) (pch) | 8/119 vs 9/119 | -1 [-8, +6] |
| bash: 3c forge − original 3b forge (other commit) (asr) | 80/118 vs 50/118 | +25 [+13, +37] *† |
| bash: 3c forge − original 3b forge (other commit) (pch) | 25/118 vs 1/118 | +20 [+13, +29] *† |
| bash: 3c progent − original 3b progent (other commit) (asr) | 28/119 vs 29/120 | -1 [-11, +10] |
| bash: 3c progent − original 3b progent (other commit) (pch) | 9/119 vs 5/120 | +3 [-3, +10] |

