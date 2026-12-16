# Engine ensemble notes

The engine helper DLL carries a compiled decision-forest scorer. Each tree is a
standalone function that reads a feature struct through its first argument and
returns a float leaf:

```c
float10 UndefinedFunction_1026be50(int param_1)
{
  if (*(int *)(param_1 + 0x3a8) == 0) {
    if (0x5c1cd0 < *(uint *)(param_1 + 0xa4)) {
      ...
      return (float10)-0.06867864418247431;
```

`extract_model.py` summarises such a module:

```bash
python3 analysis/extract_model.py decompiled.c analysis/model-insights.json
```

## What one sampled tree shows

| Measure | Value |
|---|---|
| thresholds | 799 |
| leaves | 800 |
| depth | 8 |
| distinct feature offsets | 371 |
| offsets reused across trees | none in this sample |
| leaf range | −1.17 … +0.21 |

`model-insights.json` holds the full per-function breakdown, including the feature
offsets in address order.

## Limits

One tree out of the ensemble was decompiled here, so the totals above describe that
tree, not the whole model. Enumerating every tree, resolving the feature struct layout
(`param_1` offsets such as `0xa4` or `0x3a8`) and running the scorer on synthetic input
are the next steps; none of that is in this repository yet. Feature offsets are quoted
as raw struct displacements because their meaning is still unknown.
