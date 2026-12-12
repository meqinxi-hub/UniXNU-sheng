#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Decode only DarwinBoot memory properties from a macOS IORegistry plist.

The input is the XML or binary plist produced by `ioreg -a -l` (or a plist
containing the chosen node).  Unlike dumping the whole node, this tool selects
memory-related keys and never prints MAC addresses, serial numbers, seed
values, or unrelated boot arguments.

DarwinBoot stores its range tables as little-endian (base, size) uint64 pairs.
The output contains no input path and is safe to inspect before posting.
"""
import argparse
import hashlib
import json
import plistlib
import struct
import sys
from pathlib import Path

RANGE_KEYS = {
    "darwinboot-memory-excluded",
    "darwinboot-memory-outside",
    "darwinboot-memory-outside-kept",
    "darwinboot-memory-floor",
}
SCALAR_KEYS = {"darwinboot-memory-size"}


def find_memory_dicts(value):
    if isinstance(value, dict):
        if any(isinstance(k, str) and k.startswith("darwinboot-memory") for k in value):
            yield value
        for child in value.values():
            yield from find_memory_dicts(child)
    elif isinstance(value, list):
        for child in value:
            yield from find_memory_dicts(child)


def decode_pairs(data):
    if len(data) % 16:
        raise ValueError(f"range table has {len(data)} bytes, not a multiple of 16")
    entries = []
    for slot in range(len(data) // 16):
        base, size = struct.unpack_from("<QQ", data, slot * 16)
        if base == 0 and size == 0:
            continue
        entries.append({
            "slot": slot,
            "base": f"0x{base:x}",
            "size": f"0x{size:x}",
            "end_exclusive": f"0x{base + size:x}",
        })
    return {
        "capacity_slots": len(data) // 16,
        "nonzero_count": len(entries),
        "nonzero_bytes": sum(int(e["size"], 16) for e in entries),
        "entries": entries,
    }


def decode_property(key, data):
    if not isinstance(data, bytes):
        return {"unexpected_type": type(data).__name__}
    result = {"length": len(data)}
    if key in RANGE_KEYS:
        result.update(decode_pairs(data))
    elif key in SCALAR_KEYS and len(data) == 8:
        value = struct.unpack("<Q", data)[0]
        result["little_endian_u64"] = f"0x{value:x}"
        result["bytes"] = value
    else:
        # Unknown future memory properties may contain addresses or seeds.
        # Retain only enough information to compare builds, not their contents.
        result["sha256"] = hashlib.sha256(data).hexdigest()
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("plist", type=Path)
    ap.add_argument("--output", type=Path,
                    help="write JSON here instead of stdout; refuses to overwrite")
    args = ap.parse_args()
    if args.output is not None and args.output.exists():
        raise SystemExit(f"refusing to overwrite existing output: {args.output}")
    try:
        with args.plist.open("rb") as handle:
            root = plistlib.load(handle)
        dictionaries = list(find_memory_dicts(root))
        nodes = []
        for node in dictionaries:
            properties = {}
            for key, value in sorted(node.items()):
                if isinstance(key, str) and (key.startswith("darwinboot-memory")
                                             or key in {"dram-base", "dram-size"}):
                    if key in {"dram-base", "dram-size"} and isinstance(value, bytes) and len(value) == 8:
                        number = struct.unpack("<Q", value)[0]
                        properties[key] = {"little_endian_u64": f"0x{number:x}"}
                    elif key.startswith("darwinboot-memory"):
                        properties[key] = decode_property(key, value)
            if properties:
                nodes.append(properties)
    except (OSError, plistlib.InvalidFileException, ValueError, struct.error) as exc:
        raise SystemExit(f"cannot decode memory properties: {exc}") from None

    report = {
        "format": "DarwinBoot little-endian uint64 (base, size) pairs",
        "memory_dictionary_count": len(nodes),
        "nodes": nodes,
        "scope": "selected memory properties only; no device identifiers",
    }
    text = json.dumps(report, indent=2) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
