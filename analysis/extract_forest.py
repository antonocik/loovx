#!/usr/bin/env python3
"""Recover the whole decision forest from a compiled engine module.

Each tree is a small function that reads a feature struct through its first
argument, compares displacements against 32-bit immediates and returns a double
leaf. Walking the objdump listing from every function prologue recovers the trees
without a decompiler, which makes the ensemble measurable end to end.

Usage: extract_forest.py <module.dll> [out.json]
"""

import json
import re
import struct
import subprocess
import sys

LINE = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(\S+)\s*(.*)$")
SECTION = re.compile(r"^\s*\d+\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)")
PROLOGUE = "0x4(%esp),%eax"
FEATURE_MEM = re.compile(r"0x([0-9a-f]+)\(%eax\)")
IMMEDIATE = re.compile(r"^\$0x([0-9a-f]+)")
ABSOLUTE = re.compile(r"^0x([0-9a-f]+)$")
CONDITIONAL = re.compile(r"^j(?!mp$)[a-z]+$")


def run(*args):
    return subprocess.run(args, capture_output=True, text=True, check=True).stdout


def sections(module):
    """Map virtual addresses of file-backed sections to file offsets."""
    table = []
    for line in run("objdump", "-h", module).splitlines():
        match = SECTION.match(line)
        if not match:
            continue
        name, size, vma, offset = (match.group(1), int(match.group(2), 16), int(match.group(3), 16), int(match.group(5), 16))
        if size and name.startswith("."):
            table.append((name, vma, vma + size, offset))
    return table


def decode(module):
    instructions = {}
    for line in run("objdump", "-d", module).splitlines():
        match = LINE.match(line)
        if not match:
            continue
        mnemonic = match.group(3)
        if not mnemonic[:1].isalpha():
            continue  # wrapped raw bytes, not an instruction
        length = len(match.group(2).split())
        instructions[int(match.group(1), 16)] = (length, mnemonic, match.group(4).strip())
    return instructions


def read_double(module, table, address, names=(".rdata", ".data")):
    for name, start, end, offset in table:
        if start <= address < end and name in names:
            with open(module, "rb") as handle:
                handle.seek(offset + address - start)
                raw = handle.read(8)
            if len(raw) == 8:
                return struct.unpack("<d", raw)[0]
    return None


def walk(instructions, ordered, entry, limit):
    """Traverse one function: returns feature reads, thresholds and leaf sites."""
    thresholds, features, leaves = [], set(), set()
    pending = None
    stack, seen = [entry], set()
    while stack:
        address = stack.pop()
        while True:
            if address not in instructions or address in seen or address > limit:
                break
            seen.add(address)
            length, mnemonic, operands = instructions[address]
            if mnemonic == "ret":
                break
            if mnemonic == "mov":
                match = FEATURE_MEM.match(operands.split(",")[0])
                if match:
                    pending = match.group(1)
            elif mnemonic.startswith("cmp"):
                immediate = IMMEDIATE.match(operands)
                direct = FEATURE_MEM.search(operands)
                offset = direct.group(1) if direct else pending
                if immediate and offset:
                    thresholds.append((offset, int(immediate.group(1), 16)))
                    features.add(offset)
                pending = None
            elif mnemonic.startswith("fld"):
                leaf = ABSOLUTE.match(operands)
                if leaf:
                    leaves.add(int(leaf.group(1), 16))
            elif mnemonic == "call":
                break
            elif mnemonic == "jmp":
                target = ABSOLUTE.match(operands)
                if target:
                    stack.append(int(target.group(1), 16))
                break
            elif CONDITIONAL.match(mnemonic):
                pending = None
                target = ABSOLUTE.match(operands)
                if target:
                    stack.append(int(target.group(1), 16))
            position = ordered.get(address)
            address = position if position else address + length
    return thresholds, features, leaves


def main():
    module = sys.argv[1]
    target = sys.argv[2] if len(sys.argv) > 2 else "analysis/forest.json"

    instructions = decode(module)
    addresses = sorted(instructions)
    ordered = {address: following for address, following in zip(addresses, addresses[1:])}
    table = sections(module)
    print(f"{len(instructions)} instructions decoded")

    tree_features = {}
    entries = [address for address, (_, mnemonic, operands) in instructions.items()
               if mnemonic == "mov" and operands == PROLOGUE]
    trees = []
    rejected = 0
    leaves_total = set()
    claimed = set()
    for entry in sorted(entries):
        if entry in claimed:
            continue
        thresholds, features, leaves = walk(instructions, ordered, entry, entry + 0x4000)
        # A binary tree with L leaves has L-1 internal nodes. Some compares carry a
        # 64-bit operand split across instructions, so a tenth may go uncounted.
        if len(leaves) < 8 or len(thresholds) < 0.8 * (len(leaves) - 1):
            rejected += 1
            continue
        claimed |= {entry}
        tree_features[f"0x{entry:08x}"] = features
        leaves_total |= leaves
        trees.append({
            "entry": f"0x{entry:08x}",
            "thresholds": len(thresholds),
            "leaves": len(leaves),
            "features": len(features),
        })

    histogram = {}
    for tree in trees:
        for offset in tree_features[tree["entry"]]:
            histogram[offset] = histogram.get(offset, 0) + 1
    leaf_sites = sorted(leaves_total)
    values = [read_double(module, table, site) for site in leaf_sites]
    resolved = [value for value in values if value is not None]

    report = {
        "instructions": len(instructions),
        "candidates_rejected": rejected,
        "trees": len(trees),
        "thresholds_total": sum(tree["thresholds"] for tree in trees),
        "features_distinct": len(histogram),
        "leaf_sites_distinct": len(leaf_sites),
        "leaf_values": {
            "sites": len(leaf_sites),
            "readable": len(resolved),
            "outside_data_sections": len(leaf_sites) - len(resolved),
            "min": round(min(resolved), 6) if resolved else None,
            "max": round(max(resolved), 6) if resolved else None,
            "mean": round(sum(resolved) / len(resolved), 6) if resolved else None,
            "zero": sum(1 for value in resolved if value == 0.0),
        },
        "thresholds_per_tree": {
            "min": min((tree["thresholds"] for tree in trees), default=0),
            "max": max((tree["thresholds"] for tree in trees), default=0),
        },
        "feature_reuse_top": [
            {"offset": offset, "trees": count}
            for offset, count in sorted(histogram.items(), key=lambda item: -item[1])[:15]
        ],
        "feature_offsets": sorted(histogram, key=lambda value: int(value, 16)),
        "trees_detail": trees,
    }
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    print(f"{report['trees']} trees, {report['thresholds_total']} thresholds, "
          f"{report['leaf_sites_distinct']} distinct leaf sites, "
          f"{rejected} candidate(s) rejected -> {target}")


if __name__ == "__main__":
    main()
