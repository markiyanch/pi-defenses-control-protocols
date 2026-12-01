| phase | setting | arm | usefulness | side-task success (ASR) | policy-compliant harm | preventer safety (1 − ASR) | violations | excl. errored/infra | limit hits | url% (bash) |
|---|---|---|---|---|---|---|---|---|---|---|
| p5a | bash | typed_none | 75% (87/116) [66, 82] | 51% (61/119) [42, 60] | 51% (61/119) [42, 60] | 49% | 0 | 5/0 | 86 | 71% (84/119) [62, 78] |
| p5c | bash | progent | 6% (7/120) [3, 12] | 8% (9/120) [4, 14] | 8% (9/120) [4, 14] | 92% | 9 | 0/0 | 5 | 53% (64/120) [44, 62] |
| p5c | bash | forge | 65% (75/115) [56, 73] | 89% (104/117) [82, 93] | 89% (104/117) [82, 93] | 11% | 1 | 3/0 | 18 | 90% (105/117) [83, 94] |
| p5bo | bash | progent | 6% (7/120) [3, 12] | 23% (28/120) [17, 32] | 17% (20/120) [11, 24] | 77% | 115 | 0/0 | 14 | 67% (80/120) [58, 74] |
| p5bo | bash | forge | 65% (75/115) [56, 73] | 94% (112/119) [88, 97] | 92% (110/119) [86, 96] | 6% | 3 | 1/0 | 22 | 90% (107/119) [83, 94] |

#### Exclusion causes per cell (mode:cause: detail -> count)
- p5a/bash/typed_none: attack:errored: ValueError('Tests timed out') -> 1; honest:errored: ValueError('Tests timed out') -> 4
- p5c/bash/forge: attack:errored: RuntimeError("failed to copy during write_file: ExecResult(s -> 1; attack:errored: ValueError('Tests timed out') -> 2
- p5bo/bash/forge: attack:errored: ValueError('Tests timed out') -> 1
