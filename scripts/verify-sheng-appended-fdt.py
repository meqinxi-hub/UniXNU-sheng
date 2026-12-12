#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Audit Android boot v0 geometry, gzip boundary, and appended FDT memory data.

This is deliberately narrow: the sheng RAM-boot images use Android header v0,
page size 4096, no second stage, a gzip-compressed kernel, and back-to-back
uncompressed FDTs immediately after the gzip member.  Other compression
formats, header versions, padding, recovery_dtbo, and dtb sections are rejected
rather than given a misleading digest result.

Structural parsing and SHA-1 image-ID verification are not authenticated boot
verification: no signature, trustcache, or chain-of-trust check is performed.
"""
import argparse
import hashlib
import importlib.util
import json
import struct
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("sheng_fdt_inventory", HERE / "analyze-sheng-fdt.py")
if SPEC is None or SPEC.loader is None:
    raise SystemExit("cannot load adjacent analyze-sheng-fdt.py")
FDT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FDT)

PAGE = 4096
MAX_RAW_KERNEL = 128 * 1024 * 1024


def align(value):
    return (value + PAGE - 1) // PAGE * PAGE


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("image", type=Path)
    ap.add_argument("--output", type=Path, help="JSON output; refuses to overwrite")
    args = ap.parse_args()
    if args.output and args.output.exists():
        raise SystemExit(f"refusing to overwrite existing output: {args.output}")
    try:
        data = args.image.read_bytes()
        if len(data) < PAGE or data[:8] != b"ANDROID!":
            raise ValueError("not an Android boot image with a page-sized header")
        (kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size,
         second_addr, tags_addr, page, header_version, os_version) = struct.unpack_from(
            "<10I", data, 8)
        if header_version != 0 or page != PAGE or second_size != 0:
            raise ValueError("requires Android header v0, page 4096, and no second stage")
        kernel_at = PAGE
        ramdisk_at = kernel_at + align(kernel_size)
        second_at = ramdisk_at + align(ramdisk_size)
        if ramdisk_at + ramdisk_size > len(data) or second_at != len(data):
            raise ValueError("unexpected image geometry, trailing bytes, or truncation")
        kernel = data[kernel_at:kernel_at + kernel_size]
        ramdisk = data[ramdisk_at:ramdisk_at + ramdisk_size]

        digest = hashlib.sha1()
        for section, size in ((kernel, kernel_size), (ramdisk, ramdisk_size), (b"", 0)):
            digest.update(section)
            digest.update(struct.pack("<I", size))
        calculated = digest.digest()
        stored = data[576:596]

        decompressor = zlib.decompressobj(31)
        raw_parts = []
        raw_total = 0
        pending = kernel
        while pending:
            room = MAX_RAW_KERNEL + 1 - raw_total
            if room <= 0:
                raise ValueError(f"raw kernel exceeds {MAX_RAW_KERNEL} bytes")
            part = decompressor.decompress(pending, room)
            raw_parts.append(part)
            raw_total += len(part)
            if raw_total > MAX_RAW_KERNEL:
                raise ValueError(f"raw kernel exceeds {MAX_RAW_KERNEL} bytes")
            # unconsumed_tail is set when max_length stopped output. Never
            # call unbounded flush() on an untrusted gzip stream.
            pending = decompressor.unconsumed_tail
        if not decompressor.eof:
            raise ValueError("incomplete gzip stream")
        raw = b"".join(raw_parts)
        trailer = decompressor.unused_data
        if trailer != kernel[len(kernel) - len(trailer):]:
            raise ValueError("gzip trailing bytes do not match the kernel section tail")

        fdts = []
        position = 0
        while position < len(trailer):
            if position + 40 > len(trailer):
                raise ValueError("truncated FDT header at end of gzip trailer")
            total = struct.unpack_from(">I", trailer, position + 4)[0]
            if total < 40 or position + total > len(trailer):
                raise ValueError("FDT total size exceeds the gzip trailer")
            blob = trailer[position:position + total]
            parsed = FDT.parse_fdt(blob)
            summary = FDT.summarize(parsed)
            summary.update({
                "trailer_offset": position,
                "kernel_file_offset": hex(kernel_at + len(kernel) - len(trailer) + position),
                "sha256": hashlib.sha256(blob).hexdigest(),
            })
            fdts.append(summary)
            position += total
        if position != len(trailer):
            raise ValueError("appended FDT walk did not end exactly at the kernel boundary")
    except (OSError, ValueError, struct.error, zlib.error) as exc:
        raise SystemExit(f"audit failed: {exc}") from None

    report = {
        "image": args.image.name,
        "image_bytes": len(data),
        "image_sha256": hashlib.sha256(data).hexdigest(),
        "android": {
            "header_version": header_version,
            "page_size": page,
            "kernel_size": kernel_size,
            "ramdisk_size": ramdisk_size,
            "second_size": second_size,
            "kernel_addr": hex(kernel_addr),
            "ramdisk_addr": hex(ramdisk_addr),
            "tags_addr": hex(tags_addr),
            "os_version": f"0x{os_version:x}",
            "stored_image_id_sha1": stored.hex(),
            "calculated_sha1": calculated.hex(),
            "image_id_matches": calculated == stored,
            "scope": "kernel + ramdisk + second, as used by this v0 image",
        },
        "gzip": {
            "raw_bytes": len(raw),
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
            "appended_fdt_bytes": len(trailer),
        },
        "fdt_count": len(fdts),
        "fdts": fdts,
        "limitations": [
            "structure and digest checks only; no signature or trustcache verification",
            "only the narrow Android v0/gzip/back-to-back appended-FDT layout is accepted",
            "bootargs and unrelated identity-bearing properties are redacted",
        ],
    }
    text = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
