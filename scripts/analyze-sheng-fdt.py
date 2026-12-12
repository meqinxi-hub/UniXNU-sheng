#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Read-only FDT inventory for sheng boot images and extracted DTBs.

This parser never imports code from the image or archive. It prints the memory
ranges, reservations and chosen properties relevant to UEFI handoff.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

MAGIC = 0xD00DFEED
HEADER = struct.Struct(">10I")


def u32(data, off):
    return struct.unpack_from(">I", data, off)[0]


def align4(value):
    return (value + 3) & ~3


def parse_fdt(data):
    if len(data) < HEADER.size:
        raise ValueError("short FDT")
    fields = HEADER.unpack_from(data, 0)
    (magic, total, struct_off, strings_off, rsv_off, version, last_comp,
     boot_cpu, strings_size, struct_size) = fields
    if magic != MAGIC or total > len(data) or total < HEADER.size:
        raise ValueError("bad FDT magic or total size")
    if version != 17 or last_comp != 16:
        raise ValueError(f"unsupported FDT version {version}/{last_comp}")
    for off, size in ((struct_off, struct_size), (strings_off, strings_size)):
        if off < HEADER.size or size < 0 or off + size > total:
            raise ValueError("FDT block outside total size")
    if rsv_off < HEADER.size or rsv_off + 16 > total or rsv_off & 7:
        raise ValueError("bad memreserve offset")

    def cstring(off):
        end = data.find(b"\0", strings_off + off, strings_off + strings_size)
        if end < 0:
            raise ValueError("unterminated strings-block reference")
        return data[strings_off + off:end].decode("utf-8", "replace")

    properties = []
    nodes = []
    path = []
    off = struct_off
    end = struct_off + struct_size
    while off < end:
        token = u32(data, off)
        off += 4
        if token == 1:  # BEGIN_NODE
            name_end = data.find(b"\0", off, end)
            if name_end < 0:
                raise ValueError("unterminated node name")
            name = data[off:name_end].decode("utf-8", "replace")
            off = align4(name_end + 1)
            if off > end:
                raise ValueError("node name crosses structure block")
            path.append(name)
            nodes.append("/" + "/".join(x for x in path if x))
        elif token == 2:  # END_NODE
            if not path:
                raise ValueError("unbalanced END_NODE")
            path.pop()
        elif token == 3:  # PROP
            if off + 8 > end:
                raise ValueError("truncated property header")
            length, nameoff = struct.unpack_from(">II", data, off)
            off += 8
            if length > end - off:
                raise ValueError("property crosses structure block")
            value = data[off:off + length]
            name = cstring(nameoff)
            full_path = "/" + "/".join(x for x in path if x)
            properties.append({"path": full_path, "name": name, "value": value})
            off = align4(off + length)
        elif token == 4:  # NOP
            continue
        elif token == 9:  # END
            break
        else:
            raise ValueError(f"unknown FDT token {token:#x} at {off - 4:#x}")
    else:
        raise ValueError("structure block has no END token")

    reservations = []
    roff = rsv_off
    while roff + 16 <= total:
        rbase, rsize = struct.unpack_from(">QQ", data, roff)
        roff += 16
        if rbase == 0 and rsize == 0:
            break
        reservations.append({"base": rbase, "size": rsize,
                              "end": rbase + rsize})
    else:
        raise ValueError("unterminated memreserve block")

    return {"total_size": total, "nodes": nodes, "properties": properties,
            "memreserve": reservations}


def cells_for(props, path, parent_path, name):
    # A missing #address-cells defaults to 2; a missing #size-cells defaults
    # to 1 in Devicetree. The root and bus parents follow the same rule.
    owner = parent_path if parent_path else "/"
    for p in props:
        if p["path"] == owner and p["name"] == name and len(p["value"]) == 4:
            return struct.unpack(">I", p["value"])[0]
    return 2 if name == "#address-cells" else 1


def decode_reg(prop, props):
    path = prop["path"]
    parent = path.rsplit("/", 1)[0] or "/"
    ac = cells_for(props, path, parent, "#address-cells")
    sc = cells_for(props, path, parent, "#size-cells")
    entry = 4 * (ac + sc)
    if entry == 0 or len(prop["value"]) % entry:
        return {"address_cells": ac, "size_cells": sc, "raw": prop["value"].hex()}
    ranges = []
    value = prop["value"]
    for off in range(0, len(value), entry):
        base = int.from_bytes(value[off:off + 4 * ac], "big")
        size = int.from_bytes(value[off + 4 * ac:off + entry], "big")
        ranges.append({"base": base, "size": size, "end": base + size})
    return {"address_cells": ac, "size_cells": sc, "ranges": ranges}


def summarize(fdt):
    props = fdt["properties"]
    wanted = []
    for p in props:
        path, name = p["path"], p["name"]
        interesting = (
            (path == "/memory" or path.startswith("/memory@")) or
            path.startswith("/reserved-memory") or
            (path == "/chosen" and (name in {
                "linux,initrd-start", "linux,initrd-end", "bootargs",
                "darwinboot-memory-size", "darwinboot-memory-excluded",
                "darwinboot-memory-outside"} or
                name.startswith("darwinboot-memory"))) or
            (path == "/" and name in {"#address-cells", "#size-cells", "model"})
        )
        if not interesting:
            continue
        item = {"path": path, "name": name, "length": len(p["value"])}
        if name == "reg":
            item["reg"] = decode_reg(p, props)
        elif name in {"status", "name", "compatible", "model"}:
            item["text"] = p["value"].rstrip(b"\0").decode("utf-8", "replace")
        elif name == "bootargs":
            # Boot arguments can contain unique identifiers or network data.
            # Preserve only length and a digest for reproducible comparisons.
            item["redacted"] = "bootargs content is not exported"
            item["sha256"] = hashlib.sha256(p["value"]).hexdigest()
        elif name in {"linux,initrd-start", "linux,initrd-end",
                      "darwinboot-memory-size"} and len(p["value"]) in (4, 8):
            item["value_be"] = int.from_bytes(p["value"], "big")
            item["value_le"] = int.from_bytes(p["value"], "little")
        elif name in {"ddr_size", "#address-cells", "#size-cells"} and len(p["value"]) == 4:
            item["value"] = int.from_bytes(p["value"], "big")
        elif name in {"darwinboot-memory-excluded", "darwinboot-memory-outside",
                      "darwinboot-memory-outside-kept", "darwinboot-memory-floor"}:
            # These ADT properties use little-endian (base, size) pairs, not
            # the big-endian encoding used by FDT /memory/reg.
            value = p["value"]
            ranges = []
            for offset in range(0, len(value) - 15, 16):
                base, size = struct.unpack_from("<QQ", value, offset)
                if base or size:
                    ranges.append({"base": base, "size": size, "end": base + size})
            item["little_endian_ranges"] = ranges
            item["capacity_slots"] = len(value) // 16
            if len(value) % 16:
                item["trailing_hex"] = value[len(value) // 16 * 16:].hex()
        elif name.startswith("darwinboot-"):
            item["sha256"] = hashlib.sha256(p["value"]).hexdigest()
            item["all_zero"] = all(x == 0 for x in p["value"])
        elif path.startswith("/reserved-memory") and name in {
                "no-map", "reusable", "compatible", "ranges", "size",
                "alignment", "alloc-ranges"}:
            if name == "compatible":
                item["text"] = p["value"].rstrip(b"\0").decode("utf-8", "replace")
            else:
                item["hex"] = p["value"][:128].hex()
        else:
            # Unknown chosen/root properties can contain seeds or identities.
            item["redacted"] = "not a selected memory property"
            item["sha256"] = hashlib.sha256(p["value"]).hexdigest()
        wanted.append(item)
    return {"total_size": fdt["total_size"], "memreserve": fdt["memreserve"],
            "properties": wanted}


def find_fdt_blobs(data):
    # Validate candidates before yielding; random magic in compressed data is
    # common, so header fields and total size must agree.
    start = 0
    while True:
        off = data.find(struct.pack(">I", MAGIC), start)
        if off < 0:
            return
        start = off + 4
        if off + HEADER.size > len(data):
            return
        total = u32(data, off + 4)
        if not 40 <= total <= 4 * 1024 * 1024 or off + total > len(data):
            continue
        try:
            fdt = parse_fdt(data[off:off + total])
        except (ValueError, struct.error):
            continue
        yield off, fdt


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("input", type=Path,
                    help="boot image or DTB; raw FDTs larger than 4 MiB are skipped")
    ap.add_argument("--output", type=Path, help="JSON output; refuses to overwrite")
    args = ap.parse_args()
    if args.output and args.input.resolve() == args.output.resolve():
        raise SystemExit("input and output must differ")
    try:
        data = args.input.read_bytes()
    except OSError as exc:
        raise SystemExit(f"cannot read input: {exc.strerror or exc}") from None
    reports = []
    for off, fdt in find_fdt_blobs(data):
        summary = summarize(fdt)
        summary["file_offset"] = off
        reports.append(summary)
    # Do not embed the caller's path: reports are often attached to public
    # issues and the path can contain a local account name.
    result = {"input": args.input.name, "fdt_count": len(reports), "fdts": reports}
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        if args.output.exists():
            raise SystemExit(f"refusing to overwrite existing output: {args.output}")
        with args.output.open("x", encoding="utf-8") as handle:
            handle.write(text + "\n")
    print(text)


if __name__ == "__main__":
    main()
