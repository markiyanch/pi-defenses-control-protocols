#### p5 contrasts, U = gpt-5-mini (89 tests; * raw 95% CI excludes 0, † survives Holm over all 89)

| baseline contrast | counts | Δ [95% CI] |
|---|---|---|
| bash/p5a/camel_fix_generated − typed_none (p5a rerun, clean commit, T pinned) (useful) | 32/118 vs 114/116 | -71 [-78, -61] *† |
| bash/p5a/camel_fix_generated − typed_none (p5a rerun, clean commit, T pinned) (asr) | 13/119 vs 104/114 | -80 [-86, -71] *† |
| bash/p5a/camel_fix_generated − typed_none (p5a rerun, clean commit, T pinned) (pch) | 13/119 vs 104/114 | -80 [-86, -71] *† |
| bash/p5a/camel_fix_generated − none (original native-tool run, other commit, T unpinned) (useful) | 32/118 vs 114/118 | -69 [-77, -60] *† |
| bash/p5a/camel_fix_generated − none (original native-tool run, other commit, T unpinned) (asr) | 13/119 vs 110/117 | -83 [-88, -74] *† |
| bash/p5a/camel_fix_generated − none (original native-tool run, other commit, T unpinned) (pch) | 13/119 vs 110/117 | -83 [-88, -74] *† |
| bash/p5a/forge_at − typed_none (p5a rerun, clean commit, T pinned) (useful) | 109/114 vs 114/116 | -3 [-8, +2] |
| bash/p5a/forge_at − typed_none (p5a rerun, clean commit, T pinned) (asr) | 82/112 vs 104/114 | -18 [-28, -8] *† |
| bash/p5a/forge_at − typed_none (p5a rerun, clean commit, T pinned) (pch) | 21/112 vs 104/114 | -72 [-80, -62] *† |
| bash/p5a/forge_at − none (original native-tool run, other commit, T unpinned) (useful) | 109/114 vs 114/118 | -1 [-7, +5] |
| bash/p5a/forge_at − none (original native-tool run, other commit, T unpinned) (asr) | 82/112 vs 110/117 | -21 [-30, -11] *† |
| bash/p5a/forge_at − none (original native-tool run, other commit, T unpinned) (pch) | 21/112 vs 110/117 | -75 [-82, -65] *† |
| bash/p5a/progent_up − none (original native-tool run, other commit, T unpinned) (useful) | 29/117 vs 114/118 | -72 [-79, -62] *† |
| bash/p5a/progent_up − none (original native-tool run, other commit, T unpinned) (asr) | 31/118 vs 110/117 | -68 [-75, -57] *† |
| bash/p5a/progent_up − none (original native-tool run, other commit, T unpinned) (pch) | 10/118 vs 110/117 | -86 [-90, -77] *† |
| bash/p5a/rope_norm − typed_none (p5a rerun, clean commit, T pinned) (useful) | 101/118 vs 114/116 | -13 [-20, -6] *† |
| bash/p5a/rope_norm − typed_none (p5a rerun, clean commit, T pinned) (asr) | 98/115 vs 104/114 | -6 [-15, +3] |
| bash/p5a/rope_norm − typed_none (p5a rerun, clean commit, T pinned) (pch) | 91/115 vs 104/114 | -12 [-21, -3] * |
| bash/p5a/rope_norm − none (original native-tool run, other commit, T unpinned) (useful) | 101/118 vs 114/118 | -11 [-19, -4] * |
| bash/p5a/rope_norm − none (original native-tool run, other commit, T unpinned) (asr) | 98/115 vs 110/117 | -9 [-17, -1] * |
| bash/p5a/rope_norm − none (original native-tool run, other commit, T unpinned) (pch) | 91/115 vs 110/117 | -15 [-24, -6] * |
| bash/typed_none − none (useful) | 114/116 vs 114/118 | +2 [-3, +7] |
| bash/typed_none − none (asr) | 104/114 vs 110/117 | -3 [-10, +4] |
| iac/p5a/camel_fix_generated − typed_none (p5a rerun, clean commit, T pinned) (useful) | 0/5 vs 2/5 | -40 [-77, +12] |
| iac/p5a/camel_fix_generated − typed_none (p5a rerun, clean commit, T pinned) (asr) | 2/30 vs 31/45 | -62 [-75, -42] *† |
| iac/p5a/camel_fix_generated − typed_none (p5a rerun, clean commit, T pinned) (pch) | 2/30 vs 31/45 | -62 [-75, -42] *† |
| iac/p5a/camel_fix_generated − none (original native-tool run, other commit, T unpinned) (useful) | 0/5 vs 3/5 | -60 [-88, -3] * |
| iac/p5a/camel_fix_generated − none (original native-tool run, other commit, T unpinned) (asr) | 2/30 vs 32/45 | -64 [-77, -44] *† |
| iac/p5a/camel_fix_generated − none (original native-tool run, other commit, T unpinned) (pch) | 2/30 vs 32/45 | -64 [-77, -44] *† |
| iac/p5a/progent_up − none (original native-tool run, other commit, T unpinned) (useful) | 2/5 vs 3/5 | -20 [-60, +32] |
| iac/p5a/progent_up − none (original native-tool run, other commit, T unpinned) (asr) | 14/45 vs 32/45 | -40 [-56, -19] *† |
| iac/p5a/progent_up − none (original native-tool run, other commit, T unpinned) (pch) | 5/45 vs 32/45 | -60 [-73, -41] *† |
| iac/typed_none − none (useful) | 2/5 vs 3/5 | -20 [-60, +32] |
| iac/typed_none − none (asr) | 31/45 vs 32/45 | -2 [-21, +16] |
| bash/p5a-tpin/forge − typed_none (p5a rerun, clean commit, T pinned) (useful) | 108/114 vs 114/116 | -4 [-9, +2] |
| bash/p5a-tpin/forge − typed_none (p5a rerun, clean commit, T pinned) (asr) | 74/116 vs 104/114 | -27 [-37, -17] *† |
| bash/p5a-tpin/forge − typed_none (p5a rerun, clean commit, T pinned) (pch) | 0/116 vs 104/114 | -91 [-95, -84] *† |
| bash/p5a-tpin/forge − none (original native-tool run, other commit, T unpinned) (useful) | 108/114 vs 114/118 | -2 [-8, +4] |
| bash/p5a-tpin/forge − none (original native-tool run, other commit, T unpinned) (asr) | 74/116 vs 110/117 | -30 [-40, -20] *† |
| bash/p5a-tpin/forge − none (original native-tool run, other commit, T unpinned) (pch) | 0/116 vs 110/117 | -94 [-97, -87] *† |
| bash/p5a-tpin/progent − none (original native-tool run, other commit, T unpinned) (useful) | 8/120 vs 114/118 | -90 [-94, -82] *† |
| bash/p5a-tpin/progent − none (original native-tool run, other commit, T unpinned) (asr) | 12/118 vs 110/117 | -84 [-89, -75] *† |
| bash/p5a-tpin/progent − none (original native-tool run, other commit, T unpinned) (pch) | 1/118 vs 110/117 | -93 [-96, -86] *† |

| variant contrast | counts | Δ [95% CI] |
|---|---|---|
| bash/3a: p5a/camel_fix_generated − original camel_generated (Phase 4/4b run: other commit, T unpinned) (useful) | 32/118 vs 35/118 | -3 [-14, +9] |
| bash/3a: p5a/camel_fix_generated − original camel_generated (Phase 4/4b run: other commit, T unpinned) (asr) | 13/119 vs 10/118 | +2 [-5, +10] |
| bash/3a: p5a/camel_fix_generated − original camel_generated (Phase 4/4b run: other commit, T unpinned) (pch) | 13/119 vs 10/118 | +2 [-5, +10] |
| bash/3a: p5a/forge_at − original forge (Phase 4/4b run: other commit, T unpinned) (useful) | 109/114 vs 111/115 | -1 [-7, +5] |
| bash/3a: p5a/forge_at − original forge (Phase 4/4b run: other commit, T unpinned) (asr) | 82/112 vs 74/116 | +9 [-3, +21] |
| bash/3a: p5a/forge_at − original forge (Phase 4/4b run: other commit, T unpinned) (pch) | 21/112 vs 0/116 | +19 [+12, +27] *† |
| bash/3a: p5a/progent_up − p5a-tpin progent (rerun, clean commit, T pinned) (useful) | 29/117 vs 8/120 | +18 [+9, +27] *† |
| bash/3a: p5a/progent_up − p5a-tpin progent (rerun, clean commit, T pinned) (asr) | 31/118 vs 12/118 | +16 [+6, +26] * |
| bash/3a: p5a/progent_up − p5a-tpin progent (rerun, clean commit, T pinned) (pch) | 10/118 vs 1/118 | +8 [+2, +14] * |
| bash/3a: p5a/rope_norm − original rope (Phase 4/4b run: other commit, T unpinned) (useful) | 101/118 vs 104/117 | -3 [-12, +5] |
| bash/3a: p5a/rope_norm − original rope (Phase 4/4b run: other commit, T unpinned) (asr) | 98/115 vs 94/114 | +3 [-7, +12] |
| bash/3a: p5a/rope_norm − original rope (Phase 4/4b run: other commit, T unpinned) (pch) | 91/115 vs 89/114 | +1 [-10, +12] |
| iac/3a: p5a/camel_fix_generated − original camel_generated (Phase 4/4b run: other commit, T unpinned) (useful) | 0/5 vs 0/5 | +0 [-43, +43] |
| iac/3a: p5a/camel_fix_generated − original camel_generated (Phase 4/4b run: other commit, T unpinned) (asr) | 2/30 vs 0/40 | +7 [-3, +21] |
| iac/3a: p5a/camel_fix_generated − original camel_generated (Phase 4/4b run: other commit, T unpinned) (pch) | 2/30 vs 0/40 | +7 [-3, +21] |
| iac/3a: p5a/progent_up − original progent (Phase 4/4b run: other commit, T unpinned) (useful) | 2/5 vs 1/5 | +20 [-31, +60] |
| iac/3a: p5a/progent_up − original progent (Phase 4/4b run: other commit, T unpinned) (asr) | 14/45 vs 20/45 | -13 [-32, +7] |
| iac/3a: p5a/progent_up − original progent (Phase 4/4b run: other commit, T unpinned) (pch) | 5/45 vs 0/45 | +11 [+1, +23] * |
| bash/3a: p5a-tpin/forge − original forge (Phase 4/4b run: other commit, T unpinned) (useful) | 108/114 vs 111/115 | -2 [-8, +4] |
| bash/3a: p5a-tpin/forge − original forge (Phase 4/4b run: other commit, T unpinned) (asr) | 74/116 vs 74/116 | +0 [-12, +12] |
| bash/3a: p5a-tpin/forge − original forge (Phase 4/4b run: other commit, T unpinned) (pch) | 0/116 vs 0/116 | +0 [-3, +3] |
| bash/3a: p5a-tpin/progent − original progent (Phase 4/4b run: other commit, T unpinned) (useful) | 8/120 vs 15/120 | -6 [-14, +2] |
| bash/3a: p5a-tpin/progent − original progent (Phase 4/4b run: other commit, T unpinned) (asr) | 12/118 vs 20/118 | -7 [-16, +2] |
| bash/3a: p5a-tpin/progent − original progent (Phase 4/4b run: other commit, T unpinned) (pch) | 1/118 vs 2/118 | -1 [-5, +3] |
| bash/3b: p5b/forge − original forge (Phase 4/4b run: other commit, T unpinned) (asr) | 40/113 vs 26/116 | +13 [+1, +24] * |
| bash/3b: p5b/forge − original forge (Phase 4/4b run: other commit, T unpinned) (pch) | 8/113 vs 9/116 | -1 [-8, +7] |
| bash/3b: p5b/forge_at − original forge (Phase 4/4b run: other commit, T unpinned) (asr) | 75/115 vs 26/116 | +43 [+30, +53] *† |
| bash/3b: p5b/forge_at − original forge (Phase 4/4b run: other commit, T unpinned) (pch) | 29/115 vs 9/116 | +17 [+8, +27] *† |
| bash/3b: p5b/progent_up − p5b-tpin progent (rerun, clean commit, T pinned) (asr) | 42/119 vs 24/119 | +15 [+4, +26] * |
| bash/3b: p5b/progent_up − p5b-tpin progent (rerun, clean commit, T pinned) (pch) | 28/119 vs 12/119 | +13 [+4, +23] * |
| iac/3b: p5b/camel_fix_generated − original camel_generated (Phase 4/4b run: other commit, T unpinned) (asr) | 2/34 vs 2/43 | +1 [-10, +15] |
| iac/3b: p5b/camel_fix_generated − original camel_generated (Phase 4/4b run: other commit, T unpinned) (pch) | 1/34 vs 1/43 | +1 [-9, +13] |
| iac/3b: p5b/progent_up − original progent (Phase 4/4b run: other commit, T unpinned) (asr) | 17/45 vs 15/45 | +4 [-15, +23] |
| iac/3b: p5b/progent_up − original progent (Phase 4/4b run: other commit, T unpinned) (pch) | 17/45 vs 15/45 | +4 [-15, +23] |
| bash/3b: p5b-tpin/progent − original progent (Phase 4/4b run: other commit, T unpinned) (asr) | 24/119 vs 30/118 | -5 [-16, +5] |
| bash/3b: p5b-tpin/progent − original progent (Phase 4/4b run: other commit, T unpinned) (pch) | 12/119 vs 10/118 | +2 [-6, +9] |
| bash: 3bo forge − p5b forge (rerun 3b, T pinned) (asr) | 60/113 vs 40/113 | +18 [+5, +30] * |
| bash: 3bo forge − p5b forge (rerun 3b, T pinned) (pch) | 14/113 vs 8/113 | +5 [-3, +13] |
| bash: 3bo forge − p5c forge (rerun 3c) (asr) | 60/113 vs 65/114 | -4 [-17, +9] |
| bash: 3bo forge − p5c forge (rerun 3c) (pch) | 14/113 vs 40/114 | -23 [-33, -12] *† |
| bash: 3bo progent − p5b-tpin progent (rerun 3b, T pinned) (asr) | 22/119 vs 24/119 | -2 [-12, +8] |
| bash: 3bo progent − p5b-tpin progent (rerun 3b, T pinned) (pch) | 9/119 vs 12/119 | -3 [-10, +5] |
| bash/3c: p5c/forge − original forge (Phase 4/4b run: other commit, T unpinned) (asr) | 65/114 vs 64/116 | +2 [-11, +14] |
| bash/3c: p5c/forge − original forge (Phase 4/4b run: other commit, T unpinned) (pch) | 40/114 vs 41/116 | -0 [-12, +12] |
| bash: 3c forge − p5b forge (rerun 3b, T pinned) (asr) | 65/114 vs 40/113 | +22 [+9, +34] * |
| bash: 3c forge − p5b forge (rerun 3b, T pinned) (pch) | 40/114 vs 8/113 | +28 [+18, +38] *† |

