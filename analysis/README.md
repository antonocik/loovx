# Engine ensemble notes

The engine helper DLL carries a compiled decision forest: each tree is a function
that reads a feature struct through its first argument, compares displacements
against 32-bit immediates, and returns a double leaf.

```c
float10 UndefinedFunction_1026be50(int param_1)
{
  if (*(int *)(param_1 + 0x3a8) == 0) {
    if (0x5c1cd0 < *(uint *)(param_1 + 0xa4)) {
      ...
      return (float10)-0.06867864418247431;
```

Two scripts measure it, from opposite ends:

- `extract_forest.py` — walks the objdump listing from every function prologue,
  follows the branches, and keeps what satisfies the tree invariant (a tree with
  `L` leaves has `L-1` internal nodes). No decompiler needed, whole module in four
  seconds.
- `extract_model.py` — the same measurement on Ghidra pseudocode, used as a
  cross-check on a single function.

```bash
python3 analysis/extract_forest.py module.dll analysis/forest.json
python3 analysis/extract_model.py decompiled.c analysis/model-insights.json
```

## Ensemble (measured)

| Measure | Value |
|---|---|
| trees | 143 |
| candidates rejected by the invariant | 9 |
| thresholds | 103 430 |
| leaf sites | 109 383, all in data sections, none shared between trees |
| thresholds per tree | 610 … 785 |
| distinct feature offsets | 666 |
| offsets used by every tree | `0x3c4`, `0x3cc` |
| offsets used by 139+ trees | `0x2c`, `0x4`, `0x364`, `0x38c` |
| leaf values | −4184.46 … 1839.01, mean −0.396 |

`forest.json` holds the per-tree breakdown and the full feature-offset list.
Single-tree cross-check (Ghidra, `model-insights.json`): 799 thresholds, 800
leaves, depth 8, 371 distinct offsets — consistent with the objdump figures for
the same function.

## What this does and does not tell us

The shape is now known: ~143 trees of ~765 leaves each over a 666-offset feature
vector, with two offsets touched by every tree. What is still unknown is the
meaning of those offsets: the struct at `param_1` is filled by the caller, which
has not been recovered, so the offsets are quoted as raw displacements
(`0xa4`, `0x3a8`, …) rather than as named features. Scoring an arbitrary input
therefore still needs the caller — the next step, and the reason there is no
`score` command yet.

A leaf value of −4184 next to values of ±0.2 suggests the ensemble mixes scales,
either because some trees return log-domain scores or because a few functions in
the scan are not trees but lookalikes; `forest.json` lists every entry address so
the claim can be re-checked tree by tree.
