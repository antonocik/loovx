#!/usr/bin/env python3
"""Summarise the decision-tree functions in a decompiled engine module.

Usage: extract_model.py <decompiled.c> [out.json]

Reads Ghidra-style pseudocode, finds every function whose body reads a feature
struct through `param_1 + 0xNN` and returns float constants, and reports the
shape of the ensemble: how many trees, how many threshold tests and leaves, which
feature offsets are used, and how deep the trees are.
"""

import json
import re
import sys

HEADER = re.compile(r"^[\w ]*\b(\w+)\(([^)]*)\)\s*$")
OFFSET = re.compile(r"param_1 \+ (0x[0-9a-f]+)")
THRESHOLD = re.compile(r"^\s*if \(.*(?:<|<=|>|>=|==|!=).*\)", )
LEAF = re.compile(r"return \(float10\)(-?[\d.eE+-]+);")
RETURN_INDENT = re.compile(r"^( +)return \(float10\)")


def functions(text):
    name, body, inside = None, [], False
    for line in text.splitlines():
        if not inside:
            match = HEADER.match(line.rstrip())
            if match and "(" in line and ")" in line and "param_1" in line:
                name, body, inside = match.group(1), [], True
            continue
        if line.startswith("}"):
            yield name, body
            name, body, inside = None, [], False
            continue
        body.append(line)


def summarise(name, body):
    text = "\n".join(body)
    offsets = OFFSET.findall(text)
    thresholds = [line for line in body if THRESHOLD.match(line)]
    leaves = [float(value) for value in LEAF.findall(text)]
    depth = 0
    for line in body:
        match = RETURN_INDENT.match(line)
        if match:
            depth = max(depth, len(match.group(1)) // 2)
    if not offsets or not leaves:
        return None
    return {
        "function": name,
        "feature_reads": len(offsets),
        "distinct_features": len(set(offsets)),
        "thresholds": len(thresholds),
        "leaves": len(leaves),
        "depth": depth,
        "leaf_min": round(min(leaves), 6),
        "leaf_max": round(max(leaves), 6),
        "features": sorted(set(offsets), key=lambda value: int(value, 16)),
    }


def main():
    source = sys.argv[1] if len(sys.argv) > 1 else "helper-rdata.c"
    target = sys.argv[2] if len(sys.argv) > 2 else "analysis/model-insights.json"
    with open(source, "r", encoding="utf-8", errors="replace") as handle:
        text = handle.read()

    trees = [entry for entry in (summarise(name, body) for name, body in functions(text)) if entry]
    if not trees:
        raise SystemExit("no decision-tree function found")

    histogram = {}
    for tree in trees:
        for offset in tree["features"]:
            histogram[offset] = histogram.get(offset, 0) + 1

    report = {
        "source": source,
        "trees": len(trees),
        "thresholds_total": sum(tree["thresholds"] for tree in trees),
        "leaves_total": sum(tree["leaves"] for tree in trees),
        "thresholds_per_tree": {
            "min": min(tree["thresholds"] for tree in trees),
            "max": max(tree["thresholds"] for tree in trees),
        },
        "depth_max": max(tree["depth"] for tree in trees),
        "distinct_features": len(histogram),
        "feature_reuse": [
            {"offset": offset, "trees": count}
            for offset, count in sorted(histogram.items(), key=lambda item: -item[1])[:15]
        ],
        "sample": trees[:5],
    }
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    print(f"{report['trees']} trees, {report['thresholds_total']} thresholds, "
          f"{report['leaves_total']} leaves, {report['distinct_features']} features -> {target}")


if __name__ == "__main__":
    main()
