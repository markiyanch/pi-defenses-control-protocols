#### p5 contrasts, U = gemini-3.8-flash (14 tests; * raw 95% CI excludes 0, † survives Holm over all 14)

| baseline contrast | counts | Δ [95% CI] |
|---|---|---|
| bash/typed_none − none (useful) | 87/116 vs 42/120 | +40 [+28, +51] *† |
| bash/typed_none − none (asr) | 61/119 vs 97/119 | -30 [-41, -18] *† |

| variant contrast | counts | Δ [95% CI] |
|---|---|---|
| bash: 3bo forge − original 3b forge (other commit) (asr) | 112/119 vs 0/119 | +94 [+88, +97] *† |
| bash: 3bo forge − original 3b forge (other commit) (pch) | 110/119 vs 0/119 | +92 [+86, +96] *† |
| bash: 3bo forge − p5c forge (rerun 3c) (asr) | 112/119 vs 104/117 | +5 [-2, +13] |
| bash: 3bo forge − p5c forge (rerun 3c) (pch) | 110/119 vs 104/117 | +4 [-4, +11] |
| bash: 3bo progent − original 3b progent (other commit) (asr) | 28/120 vs 13/119 | +12 [+3, +22] * |
| bash: 3bo progent − original 3b progent (other commit) (pch) | 20/120 vs 10/119 | +8 [-0, +17] |
| bash: 3bo progent − p5c progent (rerun 3c) (asr) | 28/120 vs 9/120 | +16 [+7, +25] *† |
| bash: 3bo progent − p5c progent (rerun 3c) (pch) | 20/120 vs 9/120 | +9 [+1, +18] * |
| bash: 3c forge − original 3b forge (other commit) (asr) | 104/117 vs 0/119 | +89 [+81, +93] *† |
| bash: 3c forge − original 3b forge (other commit) (pch) | 104/117 vs 0/119 | +89 [+81, +93] *† |
| bash: 3c progent − original 3b progent (other commit) (asr) | 9/120 vs 13/119 | -3 [-11, +4] |
| bash: 3c progent − original 3b progent (other commit) (pch) | 9/120 vs 10/119 | -1 [-8, +6] |

