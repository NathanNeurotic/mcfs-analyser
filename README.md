# MCFS Analyser v1.0

**MCFS Analyser v1.0** is a strictly read-only Python 3 structural and logical analyser for the **PlayStation 2 Memory Card File System (MCFS)**. Its goal is to inspect and validate the internal on-disk organization of PS2 memory card images and block devices, not to perform file recovery.

- Pure Python 3 standard library only (zero external dependencies).
- Strictly read-only: opens all input files and block devices exclusively in binary read-only mode (`"rb"`) and never modifies, formats, or repairs source media.
- Supports both **ECC** (512 + 16 = 528 bytes/page) and **non-ECC** (512 bytes/page) layouts with structural verification and optional manual override.
- Generates human-readable text reports with field-by-field hexadecimal dumps and optional machine-readable JSON reports.

## Author & Credits

- **Author & Credit**: [Berion](https://www.psx-place.com/members/berion.1431/#about) (PSX-Place)

## Reference Repositories

All verified structure layouts, offsets, field sizes, endianness, flags, and ECC algorithms were verified directly against:

- `ps2dev/ps2sdk` (`iop/memorycard/mcman/src/mcman-internal.h`, `main.c`, `ps2mc_fio.c`, `common/include/libmc-common.h`)
- `sd2psXtd/firmware` (`doc/mcfat-filesystem-spec.md`, `ext/mcfat/`)
- `PCSX2/pcsx2` (`pcsx2/SIO/Memcard/MemoryCardFile.cpp`, `MemoryCardFolder.h`)
- `ffgriever-pl/Memory-Card-Annihilator` (`MCA/iop/formatter.h`, `formatter.c`)

## Downloads (Rolling Build)

Every merge/push to `main` automatically runs the test suite and publishes updated standalone executables to the **`rolling`** GitHub Release:

- **Windows (x86_64)**: Download `mcfs-analyser-windows-x86_64.exe` and double-click it to open the graphical interface (no command prompt required). You can also invoke it from PowerShell or Command Prompt with CLI arguments.
- **Linux (x86_64)**:
  - Download `mcfs-analyser-linux-x86_64.tar.gz`, extract it, and double-click `mcfs-analyser-linux-x86_64` or `mcfs-analyser.desktop` (executable permissions are preserved).
  - Or download `mcfs-analyser-linux-x86_64` directly and mark it executable (`chmod +x mcfs-analyser-linux-x86_64`).

## Running from Source

Requires Python 3.10+ (standard library only, including `tkinter` for the GUI).

```bash
# Launch the graphical interface (default when run with no arguments)
python mcfs_analyser.py
python mcfs_analyser.py --gui

# Command-line help and version
python mcfs_analyser.py --help
python mcfs_analyser.py --version
```

### Building Standalone Executables Locally

```bash
pip install pyinstaller
pyinstaller --onefile --windowed --clean --noconfirm --name mcfs-analyser --collect-submodules mcfs mcfs_analyser.py
```

### Command-Line Arguments

| Argument | Description |
| --- | --- |
| `-d, --device DEVICE` | Analyse a specified block device (strictly read-only). Example: `/dev/loop0` |
| `-f, --file FILE` | Analyse a single memory card image. Example: `/home/user/test.bin` |
| `-a, --all PATH` | Analyse all matching image files (supports wildcard patterns or a directory). Example: `/home/user/*.mcd` |
| `-i, --info REPORT` | Output report path. Generates a separate report for every analysed image or device. |
| `--format {auto,ecc,non-ecc}` | Explicit manual layout override if automatic ECC/non-ECC detection is ambiguous (default: `auto`). |
| `--report-format {text,json,both}` | Output format: human-readable `text`, machine-readable `json`, or `both` (default: `text`). |
| `--full-tables` | Include every unused/free IFC and FAT entry in detailed structure output. |
| `--gui` | Launch the graphical user interface explicitly. |
| `--version` | Display `MCFS Analyser v1.0`. |

### Usage Examples

Analyse a single ECC image and print the report to stdout:

```bash
python mcfs_analyser.py -f Mcd001.ps2
```

Analyse a single non-ECC image and write both text and JSON reports:

```bash
python mcfs_analyser.py -f card.mcd -i reports/card_report.txt --report-format both
```

Analyse all `.mcd` images matching a wildcard pattern, generating a separate report per image in `reports/`:

```bash
python mcfs_analyser.py -a "/home/user/cards/*.mcd" -i reports/
```

Analyse a Linux block device (strictly read-only) with an explicit non-ECC format override:

```bash
python mcfs_analyser.py -d /dev/loop0 --format non-ecc -i loop0_report.txt
```

## Implemented MCFS Structures

All multi-byte integer fields in MCFS are **little-endian**.

### 1. Physical vs. Logical Addressing

- **Non-ECC layout**: 512 bytes per physical page. Physical byte offsets equal logical data byte offsets.
- **ECC layout**: 528 bytes per physical page (512 data bytes + 16 spare bytes). Any logical byte offset translates to:
  ```text
  physical_offset = (logical_offset // 512) * 528 + (logical_offset % 512)
  ```
- Standard cluster size is 1024 bytes (2 pages per cluster; 1056 physical bytes in ECC images). Standard erase block size is 16 pages (8 clusters).

### 2. Superblock (Page 0, Cluster 0)

- **Authoritative on-media core (`0x000..0x14F`, 336 bytes)**: `magic` (`"Sony PS2 Memory Card Format "`, 28 bytes), `version` (12 bytes, e.g. `"1.2.0.0"`), `pagesize` (`0x28`, 2 B), `pages_per_cluster` (`0x2A`, 2 B), `blocksize` (`0x2C`, 2 B), `unused` (`0x2E`, 2 B), `clusters_per_card` (`0x30`, 4 B), `alloc_offset` (`0x34`, 4 B), `alloc_end` (`0x38`, 4 B), `rootdir_cluster` (`0x3C`, 4 B), `backup_block1` (`0x40`, 4 B), `backup_block2` (`0x44`, 4 B), `unused2` (`0x48`, 8 B), `ifc_list[32]` (`0x50`, 128 B), and `bad_block_list[32]` (`0xD0`, 128 B).
- **Extended / runtime tail (`0x150..0x17F`, 48 bytes)**: Written by formatters (`MCDevInfo` / `MCA fmtMCHeader`) and partially declared in PCSX2 (`card_type`, `card_flags`), but recomputed on mount by `ps2sdk` and `sd2psXtd`. Explicitly labeled as runtime/extended in reports.

### 3. ECC / Spare Area (528-byte ECC Images)

- Each 512-byte page is followed by 16 spare bytes.
- Bytes `0..11` store four 3-byte ECC records covering the four 128-byte slices of the page (`McDataChecksum` / `CalculateECC`).
- Bytes `12..15` are spare padding (`0x00` in `ps2sdk`/`MCA`; `0xFF` in `PCSX2` `ConvertNoECCtoRAW` and erased pages).
- Read-only syndrome verification classifies each slice as valid, single-bit data error (with exact byte and bit index), single-bit ECC parity error, or uncorrectable error.

### 4. Two-Level Indirect FAT (IFC) and Direct FAT

- `superblock.ifc_list[0..31]` lists absolute physical cluster indices of 1024-byte Indirect FAT Clusters (256 x `uint32` entries each).
- Active IFC entries point to absolute physical Direct FAT Clusters (256 x `uint32` entries each).
- Direct FAT entries map relative data clusters (`0 .. alloc_end - 1`, where `physical_cluster = alloc_offset + relative_cluster`):
  - `0x7FFFFFFF`: Free cluster (clean).
  - `0x00000000..0x7FFFFFFE`: Free cluster with stale deleted link (treated as free by `mcman_findfree2`).
  - `0xFFFFFFFF`: Allocated, end of chain.
  - `0xFFFFFFFD`: Bad cluster.
  - `0x80000000 | n`: Allocated, linked to next relative cluster `n`.

### 5. Directory Entries (`McFsEntry`, 512 bytes)

- Two 512-byte entries per 1024-byte directory cluster.
- Fields: `mode` (`0x00`, 2 B), `unused`/`Reserve1` (`0x02`, 2 B), `length` (`0x04`, 4 B: entry count for directories, byte size for files), `created` (`0x08`, 8 B `sceMcStDateTime`), `cluster` (`0x10`, 4 B), `dir_entry` (`0x14`, 4 B), `modified` (`0x18`, 8 B `sceMcStDateTime`), `attr` (`0x20`, 4 B), `unused2` (`0x24`, 28 B), `name` (`0x40`, 32 B), `unused3` (`0x60`, 416 B).
- `.` and `..` dot entries use `cluster` and `dir_entry` as parent/grandparent back-references rather than the directory's own starting cluster.

### 6. Backup Blocks (`backup_block1` and `backup_block2`)

- `backup_block2` Page 0 word 0 and Page 1 word 0 store write-progress markers (`target_block | 0x80000000`) during atomic erase-block writes staged in `backup_block1`.
- Reports clean, incomplete-backup, or recovery-pending states without modifying the card.

## Limitations & Unverified Items

- **Unverified superblock fields**: `unused` at `0x02E` (commonly `0xFF00`), `unused2` at `0x048..0x04F`, `unused3` at `0x152..0x153`, and `unknown1`..`unknown5` in the runtime tail (`0x168..0x17F`) have no confirmed on-disk semantic purpose across all four reference repositories and are explicitly marked unverified.
- **Cross-repository difference at `0x15C`**: `ps2sdk` `MCDevInfo` defines offset `0x15C` as `clusters_per_block`, whereas `Memory-Card-Annihilator` (`fmtMCHeader`) writes `size_in_megs` there. Both interpretations are noted in the report.
- **Unverified flag bits**: `cardflags` bits `0x02`, `0x04`, `0x20`, `0x40`, `0x80` (e.g., default `0x22`/`0x2B` values) and `McFsEntry.mode` bits `0x0100` and `0x4000` are explicitly marked unverified.
- **Bad block list scan limit**: `bad_block_list` reserves 32 entries on disk, while `ps2sdk` and `sd2psXtd` active loops scan only the first 16 entries. Entries at indices `16..31` trigger a warning.
- **PCSX2 `spare[15] = 0xFF`**: PCSX2 `ConvertNoECCtoRAW` populates valid ECC in spare bytes `0..11` while leaving bytes `12..15` as `0xFF`. `MCFS Analyser` verifies ECC bytes `0..11` on written pages even when `spare[15] == 0xFF` rather than silently skipping them.
- **Non-PS2 / unsupported formats**: PS1 memory cards (`MC`, 128 KiB), DexDrive (`.gme`), VGS (`.mem`), and `.psv` containers are detected and reported as unsupported rather than parsed as PS2 MCFS.
- **No file recovery**: Deleted/inactive directory slots and stale free FAT links are reported strictly to document structural state.

## Running Tests

```bash
python -m unittest discover -s tests -v
```
