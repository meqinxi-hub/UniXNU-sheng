#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build narrowly patched RAM-boot images for early SEC memory-map experiments.

The official 4e782bdc MemoryMapLib fallback describes:
  0x880000000 + 0x3B300000 = 0x8BB300000
although ABL/Android report the first usable segment ending at 0x8B8700000.
The optional Length patch changes that initializer to 0x38700000.  The optional
count-store NOP keeps mPreparedCount at its initialized zero so GetMemoryMap()
selects gMemoryDescriptor instead of the dynamically prepared map.  Both are
in the uncompressed BootShim+FV prefix.  The ramdisk, appended FDTs, shim,
os_version, and every other uncompressed byte are preserved.  The output is an
Android boot image for `fastboot boot`; this script never touches a device.
"""

import argparse
import gzip
import hashlib
import json
import os
import struct
import tempfile
import zlib
from pathlib import Path

PAGE = 4096
BOOT_LIMIT = 201_326_592
EXPECTED_INPUT_SHA256 = "062d2bcd47cc84f512085b0de7a027aee1802d3483dd60f2fa12a2bb689ac5e0"
EXPECTED_RAW_SHA256 = "813b266c0a737c606d935b96e966c31851eff1ceb67bc41810c24f35706986a7"
NAME_OFFSET = 0xFED0
ADDRESS_OFFSET = 0xFEF0
LENGTH_OFFSET = 0xFEF8
COUNT_STORE_OFFSET = 0x3E1C
OLD_COUNT_STORE = bytes.fromhex("881f05f9")  # str x8, [x28, #0xa38]
NOP = bytes.fromhex("1f2003d5")
OLD_BASE = 0x880000000
OLD_LENGTH = 0x3B300000
NEW_LENGTH = 0x38700000
EXPECTED_NAME = b"DRAM bank 1 low\0"


def align(value: int) -> int:
    return (value + PAGE - 1) // PAGE * PAGE


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require(condition: bool, message: str) -> None:
    """Validation that remains active under python -O."""
    if not condition:
        raise SystemExit(f"verification failed: {message}")


def parse_boot(data: bytes, label: str) -> dict:
    if len(data) < PAGE or data[:8] != b"ANDROID!":
        raise SystemExit(f"{label}: not an Android boot v0 image")
    (kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size,
     second_addr, tags_addr, page, header_version, os_version) = struct.unpack_from(
        "<10I", data, 8)
    if header_version != 0 or page != PAGE or second_size != 0:
        raise SystemExit(f"{label}: require v0/page4096/no-second")
    kernel_at = PAGE
    ramdisk_at = kernel_at + align(kernel_size)
    second_at = ramdisk_at + align(ramdisk_size)
    if ramdisk_at + ramdisk_size > len(data) or second_at != len(data):
        raise SystemExit(f"{label}: unexpected boot image geometry or trailing data")
    kernel = data[kernel_at:kernel_at + kernel_size]
    ramdisk = data[ramdisk_at:ramdisk_at + ramdisk_size]
    decoder = zlib.decompressobj(31)
    raw = decoder.decompress(kernel) + decoder.flush()
    if not decoder.eof:
        raise SystemExit(f"{label}: incomplete kernel gzip stream")
    fvh = raw.find(b"_FVH", 192)
    if fvh != 232 or raw[56:60] != b"ARMd":
        raise SystemExit(f"{label}: unexpected raw prefix layout")
    return {
        "data": data,
        "kernel_size": kernel_size,
        "kernel_addr": kernel_addr,
        "ramdisk_size": ramdisk_size,
        "ramdisk_addr": ramdisk_addr,
        "second_size": second_size,
        "second_addr": second_addr,
        "tags_addr": tags_addr,
        "os_version": os_version,
        "kernel": kernel,
        "ramdisk": ramdisk,
        "raw": raw,
        "shim": raw[:192],
        "firmware": raw[192:],
        "fdt": decoder.unused_data,
    }


def android_digest(kernel: bytes, ramdisk: bytes) -> bytes:
    digest = hashlib.sha1()
    for section in (kernel, ramdisk, b""):
        digest.update(section)
        digest.update(struct.pack("<I", len(section)))
    return digest.digest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--low-length", choices=("original", "8b87"), default="8b87",
                        help="keep 0x3B300000 or change only the low-bank Length to 0x38700000")
    parser.add_argument("--force-static", choices=("off", "nop-count-store"), default="off",
                        help="optionally NOP the sole successful mPreparedCount store at raw 0x3E1C")
    parser.add_argument("--allow-other-source", action="store_true",
                        help="bypass exact source/raw SHA-256 pins; field and layout checks remain")
    args = parser.parse_args()
    new_length = OLD_LENGTH if args.low_length == "original" else NEW_LENGTH

    if args.out.exists() or args.report.exists():
        raise SystemExit("output image and report must not already exist")
    identities = {os.path.realpath(args.source), os.path.realpath(args.out),
                  os.path.realpath(args.report)}
    if len(identities) != 3:
        raise SystemExit("source, output and report paths must be distinct")
    source_stat = args.source.stat()
    if not args.source.is_file():
        raise SystemExit("source must be a regular file")
    source_bytes = args.source.read_bytes()
    source_hash = sha256(source_bytes)
    if source_hash != EXPECTED_INPUT_SHA256 and not args.allow_other_source:
        raise SystemExit(f"unexpected source SHA256 {source_hash}")

    source = parse_boot(source_bytes, str(args.source))
    raw = source["raw"]
    if sha256(raw) != EXPECTED_RAW_SHA256 and not args.allow_other_source:
        raise SystemExit(f"unexpected raw-prefix SHA256 {sha256(raw)}")
    if raw[NAME_OFFSET:NAME_OFFSET + len(EXPECTED_NAME)] != EXPECTED_NAME:
        raise SystemExit("DRAM bank 1 low name does not match expected offset")
    if struct.unpack_from("<Q", raw, ADDRESS_OFFSET)[0] != OLD_BASE:
        raise SystemExit("unexpected low-bank base")
    if struct.unpack_from("<Q", raw, LENGTH_OFFSET)[0] != OLD_LENGTH:
        raise SystemExit("unexpected low-bank length")
    if raw[COUNT_STORE_OFFSET:COUNT_STORE_OFFSET + 4] != OLD_COUNT_STORE:
        raise SystemExit("unexpected mPreparedCount success-store instruction")
    pair = struct.pack("<QQ", OLD_BASE, OLD_LENGTH)
    if raw.find(pair) != ADDRESS_OFFSET or raw.find(pair, ADDRESS_OFFSET + 1) != -1:
        raise SystemExit("expected low-bank descriptor pair is not unique")

    patched = bytearray(raw)
    if new_length != OLD_LENGTH:
        struct.pack_into("<Q", patched, LENGTH_OFFSET, new_length)
    if args.force_static == "nop-count-store":
        patched[COUNT_STORE_OFFSET:COUNT_STORE_OFFSET + 4] = NOP
    expected_raw_changes = set()
    if new_length != OLD_LENGTH:
        expected_raw_changes.update(
            i for i in range(LENGTH_OFFSET, LENGTH_OFFSET + 8) if raw[i] != patched[i])
    if args.force_static != "off":
        expected_raw_changes.update(
            i for i in range(COUNT_STORE_OFFSET, COUNT_STORE_OFFSET + 4) if raw[i] != patched[i])
    raw_changes = [i for i, (a, b) in enumerate(zip(raw, patched)) if a != b]
    if set(raw_changes) != expected_raw_changes:
        raise SystemExit(f"unexpected raw changes: {raw_changes}")
    if len(raw_changes) > 6:
        raise SystemExit(f"too many raw changes for this narrowly defined patch: {raw_changes}")

    combined = bytes(patched)
    if combined == raw:
        # Preserve the original gzip stream when there is no prefix change.
        # This makes original/off an exact copy instead of a recompression.
        kernel = source["kernel"]
    else:
        kernel = gzip.compress(combined, compresslevel=9, mtime=0) + source["fdt"]
    ramdisk = source["ramdisk"]
    header = bytearray(source_bytes[:PAGE])
    struct.pack_into("<I", header, 8, len(kernel))
    struct.pack_into("<I", header, 16, len(ramdisk))
    # Preserve source os_version and every other header field.  Refresh the
    # Android v0 SHA1 exactly as the boot-image format requires.
    struct.pack_into("<I", header, 44, source["os_version"])
    header[576:608] = android_digest(kernel, ramdisk) + bytes(12)

    output = (bytes(header) + kernel + bytes(align(len(kernel)) - len(kernel))
              + ramdisk + bytes(align(len(ramdisk)) - len(ramdisk)))
    if len(output) > BOOT_LIMIT:
        raise SystemExit(f"output exceeds boot partition: {len(output)}")
    checked = parse_boot(output, "<memory>")
    require(checked["raw"] == combined, "raw round trip")
    require(checked["shim"] == source["shim"], "BootShim changed")
    require(checked["fdt"] == source["fdt"], "appended FDT changed")
    require(checked["ramdisk"] == ramdisk, "ramdisk changed")
    for field in ("kernel_addr", "ramdisk_addr", "second_addr", "tags_addr",
                  "os_version", "second_size"):
        require(checked[field] == source[field], f"{field} changed")
    require(struct.unpack_from("<Q", checked["raw"], ADDRESS_OFFSET)[0] == OLD_BASE,
            "low-bank base changed")
    require(struct.unpack_from("<Q", checked["raw"], LENGTH_OFFSET)[0] == new_length,
            "low-bank length")
    expected_store = NOP if args.force_static == "nop-count-store" else OLD_COUNT_STORE
    require(checked["raw"][COUNT_STORE_OFFSET:COUNT_STORE_OFFSET + 4] == expected_store,
            "prepared-count instruction")
    require(hashlib.sha1(
        checked["kernel"] + struct.pack("<I", len(checked["kernel"]))
        + checked["ramdisk"] + struct.pack("<I", len(checked["ramdisk"]))
        + b"" + struct.pack("<I", 0)).digest() == checked["data"][576:596],
        "Android v0 SHA1")

    header_changes = [i for i, (a, b) in enumerate(zip(source["data"][:PAGE], header))
                      if a != b]
    allowed_header = set(range(8, 12)) | set(range(576, 596))
    require(set(header_changes) <= allowed_header, f"unexpected header offsets {header_changes}")
    if new_length == OLD_LENGTH and args.force_static == "off":
        require(output == source_bytes, "no-op mode changed the image")
    all_raw_changes = [
        {"raw_offset": i, "old": f"0x{raw[i]:02x}", "new": f"0x{patched[i]:02x}"}
        for i in raw_changes
    ]
    report = {
        "source": args.source.name,
        "source_sha256": source_hash,
        "source_bytes": len(source_bytes),
        "source_kernel_bytes": len(source["kernel"]),
        "source_raw_sha256": sha256(raw),
        "output": args.out.name,
        "output_sha256": sha256(output),
        "output_bytes": len(output),
        "output_kernel_bytes": len(kernel),
        "output_raw_sha256": sha256(combined),
        "boot_partition_limit_bytes": BOOT_LIMIT,
        "patch": {
            "low_length_option": args.low_length,
            "force_static_option": args.force_static,
            "meaning": "early SEC low-bank Length and/or mPreparedCount success-store",
            "name_raw_offset": NAME_OFFSET,
            "address_raw_offset": ADDRESS_OFFSET,
            "length_raw_offset": LENGTH_OFFSET,
            "count_store_raw_offset": COUNT_STORE_OFFSET,
            "old_count_store": OLD_COUNT_STORE.hex(),
            "new_count_store": (NOP if args.force_static == "nop-count-store"
                                else OLD_COUNT_STORE).hex(),
            "count_store_effect": (
                "NOP sole success update; entry zero-initialization remains, "
                "so GetMemoryMap selects gMemoryDescriptor"
                if args.force_static == "nop-count-store" else "unchanged"),
            "old_base": f"0x{OLD_BASE:x}",
            "old_length": f"0x{OLD_LENGTH:x}",
            "old_end_exclusive": f"0x{OLD_BASE + OLD_LENGTH:x}",
            "new_length": f"0x{new_length:x}",
            "new_end_exclusive": f"0x{OLD_BASE + new_length:x}",
            "changed_raw_bytes": all_raw_changes,
        },
        "preserved": {
            "shim_sha256": sha256(source["shim"]),
            "appended_fdt_bytes": len(source["fdt"]),
            "appended_fdt_sha256": sha256(source["fdt"]),
            "ramdisk_bytes": len(ramdisk),
            "ramdisk_sha256": sha256(ramdisk),
            "os_version": f"0x{source['os_version']:x}",
            "menu_and_data_reset_flags": "unchanged inside ramdisk",
        },
        "android_header_changed_offsets": header_changes,
        "android_sha1_verified": True,
        "round_trip_verified": True,
        "scope": "selected length and/or prepared-count patch only; gzip and Android container necessarily re-encoded",
        "device_operation_when_requested": "one explicitly authorized fastboot boot only; no flash/erase/slot change",
        "not_a_complete_memory_map_fix": "this changes early SEC policy only; the final UEFI/DarwinBoot map and other inaccessible ranges remain unverified",
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    # Write a complete temporary image in the destination directory, then
    # atomically publish it. Existing outputs are never replaced.
    fd, temporary_name = tempfile.mkstemp(prefix=f".{args.out.name}.", dir=args.out.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(output)
            handle.flush()
            os.fsync(handle.fileno())
        if args.out.exists():
            raise SystemExit("output appeared during verification; refusing to replace it")
        os.link(temporary, args.out)
    finally:
        temporary.unlink(missing_ok=True)
    try:
        with args.report.open("x", encoding="utf-8") as handle:
            handle.write(json.dumps(report, indent=2) + "\n")
    except FileExistsError:
        # The image is valid, but do not overwrite a concurrently created report.
        raise SystemExit("report appeared during verification; image was written, report was not") from None
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
