# sheng 16 GB-class memory handoff, 2026-12-12

This record documents read-only memory evidence and an early SEC experiment
for the 16 GB-class `sheng` variant. It does **not** make all installed DRAM
available to macOS. The tested macOS session still reported
`hw.memsize = 7,026,491,392` bytes. No complete final UEFI memory map or live
`/memory/ddr_size` value was obtained.

## Scope and source revisions

- Device family: Xiaomi Pad 6S Pro 12.4, `sheng`, SM8550.
- Android reported `MemTotal: 15,826,780 kB` in the captured bugreport. This
  supports a 16 GB-class hardware variant, but does not mean Android can
  allocate every physical byte.
- macOS 27.3, build `26C5035r`, reported 8 CPUs and
  `hw.memsize = 7,026,491,392` bytes (about 6.54 GiB). The same byte count was
  observed before and after the unrelated GPU diagnostic experiment.
- The tested boot transport came from fork commit
  `24087f2074796a297f970a729b03171c3c6bb809`. The UEFI source pin in
  `.github/workflows/macos-lab.yml` was
  `4e782bdcb040f3e5b1754b7f11f28a75e1a98871`.
- Do not copy these values to the 8 GiB `sheng` records. In particular, do not
  reuse the 12 GiB `huanmeng` floor, bank lengths, or outside table without a
  fresh memory map for this hardware.

## Current DarwinBoot ADT properties

The selected `/chosen` properties were decoded from a macOS IORegistry plist
with `scripts/decode-sheng-memory-adt.py`. Their tables contain little-endian
`(base, size)` uint64 pairs. Empty slots are omitted below.

`darwinboot-memory-size` is `0x180000000` (6 GiB). It is the requested high
memory window, not the final physical memory count.

### Excluded ranges

| Base | Size | Exclusive end |
| ---: | ---: | ---: |
| `0x8B8700000` | `0x7900000` | `0x8C0000000` |
| `0xA00000000` | `0x4000` | `0xA00004000` |

The table has 64 slots. Its two nonzero sizes total `0x7904000`.

### Outside ranges

The 64-slot table has 18 nonzero entries totaling `0x436F7000` bytes before
XNU probing, reservation splitting, or adoption limits. This sum is **not**
the number of pages XNU actually adopts.

| # | Base | Size | Exclusive end |
| ---: | ---: | ---: | ---: |
| 0 | `0x082800000` | `0x04600000` | `0x086E00000` |
| 1 | `0x089800000` | `0x01000000` | `0x08A800000` |
| 2 | `0x0A5600000` | `0x02001000` | `0x0A7601000` |
| 3 | `0x0A7602000` | `0x00003000` | `0x0A7605000` |
| 4 | `0x0A760D000` | `0x009F3000` | `0x0A8000000` |
| 5 | `0x0B39DB000` | `0x04623000` | `0x0B7FFE000` |
| 6 | `0x0B9800000` | `0x0CF82000` | `0x0C6782000` |
| 7 | `0x0C67E2000` | `0x00013000` | `0x0C67F5000` |
| 8 | `0x0C67F8000` | `0x00017000` | `0x0C680F000` |
| 9 | `0x0C6A0F000` | `0x00009000` | `0x0C6A18000` |
| 10 | `0x0C6A3C000` | `0x00011000` | `0x0C6A4D000` |
| 11 | `0x0C6A4E000` | `0x00037000` | `0x0C6A85000` |
| 12 | `0x0C6AF5000` | `0x0003B000` | `0x0C6B30000` |
| 13 | `0x0C6C00000` | `0x003DD000` | `0x0C6FDD000` |
| 14 | `0x0C719F000` | `0x05B61000` | `0x0CCD00000` |
| 15 | `0x0CCF80000` | `0x0B080000` | `0x0D8000000` |
| 16 | `0x0E671D000` | `0x190E3000` | `0x0FF800000` |
| 17 | `0x880000000` | `0x00004000` | `0x880004000` |

`darwinboot-memory-outside-kept` contains one pair,
`0xD0000000 + 0x10000`, for the retained audio DSP buffer.

Both `dram-base` and `dram-size` decode as `0x80000000` in this capture. The
latter describes the lower 2 GiB DRAM span, not total installed RAM.

## ABL log boundaries are not the final UEFI map

The captured ABL log listed:

```text
0x880000000 + 0x38700000  -> end 0x8B8700000
0x8C0000000 + 0x140000000 -> end 0xA00000000
0xA00000000 + 0x200000000 -> end 0xC00000000
0x8B8900000 + 0x1E00000   -> end 0x8BA700000
```

These are ABL handoff records, not the final UEFI `GetMemoryMap()`, and do not
prove which pages XNU may safely adopt.

Attempts to read `/proc/device-tree/memory/ddr_size`, `/memory/reg`, and
related Android FDT properties without root returned permission denied. It is
therefore **not established** that the live UEFI preparatory function fell
back to its static table. Its source requires `ddr_size == 8`; the live value
remains unknown on this 16 GB-class device.

## Early SEC experiment

`uefi-sheng` `4e782bdcb040` has a static first low-bank descriptor:

```text
base   0x880000000
length 0x3B300000
end    0x8BB300000
```

The experiment changes only that initializer length to `0x38700000`, ending at
`0x8B8700000`, and optionally NOPs the successful `mPreparedCount = Count`
store at uncompressed prefix offset `0x3E1C`. The zero initializer near raw
offset `0x1328` remains. This makes `GetMemoryMap()` select its static
`gMemoryDescriptor` table. It does **not** skip FDT parsing or temporary map
creation.

The builder enforces exact source/raw hashes by default, verifies the unique
base/length pair and instruction bytes, preserves the ramdisk, appended FDT,
BootShim, and Android header fields except kernel size/image ID, and validates
the result before publishing it. It never invokes fastboot.

### Reproducible artifacts

Input `macos_273_official-packed-menu600.img`:

```text
SHA256     062d2bcd47cc84f512085b0de7a027aee1802d3483dd60f2fa12a2bb689ac5e0
bytes      78,479,360
raw SHA256 813b266c0a737c606d935b96e966c31851eff1ceb67bc41810c24f35706986a7
```

| Mode | Output SHA256 |
| --- | --- |
| low length `0x38700000`, dynamic count retained | `18ea6efa30d8fadf5ce5eb62365252d03c94a168ed53f2ed547f66c227cc3fc9` |
| original length `0x3B300000`, static selected | `d046fcf7f110ab2d773a6d0096d799341b4d94783e0ca2f1e0d0e0836505a415` |
| low length `0x38700000`, static selected | `52197044966331acb02df6b40080676fa3a1541e8c578755d2ff5237db5d2219` |

The original-length/dynamic-off mode preserves the input byte for byte. After
the builder cleanup, all four modes were regenerated and checked. The combined
and static-original images matched the previous files byte for byte; the
low-bank-only image matched its recorded hash.

Combined-image preserved inputs:

```text
ramdisk bytes 73,543,880
ramdisk SHA256 fa573472f62a04e7dc2bc4f1bcd8822d7c8a3e55463e0e84573b12125ff23b89
appended FDT bytes 3,885,131
appended FDT SHA256 6d9fc5b4eca747f545fc5195666e15ce2a137fad1b6c75679ba1a5bc81f03d66
BootShim SHA256 174b326ac29dd166af4cabb948318eba006ed9c7a60aa86ec736959686052a5b
os_version 0x220001a8
```

### Hardware observation and limit

The combined `521970…` image was sent once with `fastboot boot`. No flash,
erase, slot switch, or Data reset was performed. It reached the Apple progress
bar and then a black screen with a visible pointer. The user later entered
fastboot manually, so the return to fastboot was not a measured watchdog reset.

This proves only that the boot progressed beyond the earlier DarwinBoot
cache-flush abort in that session. It does not prove a complete or correct
memory map, successful installation, stable GUI, or availability of all DRAM.
Current `hw.memsize` remains about 6.54 GiB.

The earlier `dc civac,x0` external abort at `FAR/X0 = 0x8B8700000` and
`X1 = 0x8BB300000` was a cache-maintenance access fault, not proof of bad
physical RAM. Final pre-`ExitBootServices` descriptors and page-table access
policy are still needed.

## Next evidence to collect

1. Capture the final UEFI `GetMemoryMap()` after the last map rebuild and
   immediately before `ExitBootServices`: type, physical start, page count,
   attributes, and end for every range intersecting
   `0x880000000..0x8C0000000`.
2. Read live `/memory/reg`, `/memory/ddr_size`, reserved-memory, memreserve,
   and initrd properties through an authorized path.
3. Record `darwinboot-memory-outside`, actual adopted/refused page counters,
   and final window exclusions from the same boot.
4. Change one variable at a time and retain a known-good RAM-boot fallback.
   Do not flash or switch slots as part of these experiments.

## Reproduce the local checks

```sh
python3 scripts/test-sheng-memory-tools.py
python3 scripts/verify-sheng-appended-fdt.py boot.img --output boot-audit.json
python3 scripts/analyze-sheng-fdt.py boot.img --output fdt-inventory.json
python3 scripts/decode-sheng-memory-adt.py chosen-ioreg.plist --output chosen-memory.json
python3 scripts/patch-sheng-early-memory-map.py \
  --source macos_273_official-packed-menu600.img \
  --out static-lowbank8b87.img --report build-report.json \
  --low-length 8b87 --force-static nop-count-store
```

The diagnostic parsers redact bootargs values and identity-bearing root and
chosen properties. Review any additional device logs before publication:
bugreports, raw FDTs, crash archives, MAC addresses, serial numbers, seeds,
account data, and unique chip identifiers are intentionally excluded.
