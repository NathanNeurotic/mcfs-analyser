"""Verified PlayStation 2 Memory Card File System (MCFS) constants and metadata.

All structural definitions, offsets, bit masks, and lookup tables in this module
are verified against the four primary reference repositories:
  - ps2dev/ps2sdk (iop/memorycard/mcman/src/mcman-internal.h, main.c, ps2mc_fio.c, common/include/libmc-common.h)
  - sd2psXtd/firmware (doc/mcfat-filesystem-spec.md, ext/mcfat/)
  - PCSX2/pcsx2 (pcsx2/SIO/Memcard/MemoryCardFile.cpp, MemoryCardFolder.h)
  - ffgriever-pl/Memory-Card-Annihilator (MCA/iop/formatter.h, formatter.c)

Fields or flags whose meaning could not be confirmed across the reference
implementations are explicitly labeled as unverified.
"""

from __future__ import annotations

# Superblock signature and sizes
# Verified in all four reference repositories.
SUPERBLOCK_MAGIC = b"Sony PS2 Memory Card Format "  # 28 bytes (includes trailing space)
SUPERBLOCK_CORE_SIZE = 0x150  # 336 bytes: authoritative on-media superblock (ps2sdk/sd2psXtd mount copies 0x000..0x14F)
SUPERBLOCK_EXTENDED_SIZE = 0x180  # 384 bytes: full MCDevInfo / MCA fmtMCHeader size

# Standard physical and logical geometry defaults
DEFAULT_PAGE_SIZE = 512
ECC_SPARE_SIZE = 16
ECC_PAGE_SIZE = DEFAULT_PAGE_SIZE + ECC_SPARE_SIZE  # 528 bytes
DEFAULT_CLUSTER_SIZE = 1024
DEFAULT_PAGES_PER_CLUSTER = 2
DEFAULT_PAGES_PER_BLOCK = 16
ECC_SLICE_SIZE = 128
ECC_SLICES_PER_PAGE = 4
ECC_BYTES_PER_SLICE = 3
ECC_TOTAL_BYTES_PER_PAGE = ECC_SLICES_PER_PAGE * ECC_BYTES_PER_SLICE  # 12 bytes

# Table capacities
FAT_ENTRIES_PER_CLUSTER = 256
IFC_LIST_COUNT = 32
BAD_BLOCK_LIST_COUNT = 32
ACTIVE_BAD_BLOCK_SCAN_LIMIT = 16  # ps2sdk and sd2psXtd active bad-block loops scan only the first 16 entries

# Directory entry dimensions (McFsEntry)
DIR_ENTRY_SIZE = 512
DIR_ENTRY_NAME_SIZE = 32

# Standard PS2 memory card logical capacities in MiB (sd2psXtd supports 1..128 MiB)
STANDARD_CARD_SIZES_MB: tuple[int, ...] = (1, 2, 4, 8, 16, 32, 64, 128)

# File extension format hints (initial hint only; verified structurally)
ECC_EXTENSIONS: frozenset[str] = frozenset({".ps2", ".vm2"})
NON_ECC_EXTENSIONS: frozenset[str] = frozenset({".bin", ".mcd", ".mc2"})

# Known non-PS2 memory card / container signatures (verified in MCA formatter.c and PCSX2)
PS1_MAGIC = b"MC"
PS1_CARD_SIZE = 0x20000  # 128 KiB
DEXDRIVE_MAGIC = b"123-456-STD"
VGS_MAGIC = b"VgsM"
PSV_MAGIC = b"PSV"

# Memory card device types (ps2sdk libmc-common.h & MCA formatter.h)
CARD_TYPES: dict[int, str] = {
    0: "No Card (sceMcTypeNoCard)",
    1: "PlayStation 1 Memory Card (sceMcTypePS1)",
    2: "PlayStation 2 Memory Card (sceMcTypePS2)",
    3: "PocketStation / PDA (sceMcTypePDA)",
}

# Physical card flags (ps2sdk mcman-internal.h & sd2psXtd mcfat-filesystem-spec.md)
# Format: bitmask -> (name, verification_status, description)
CARD_FLAGS: dict[int, tuple[str, str, str]] = {
    0x01: ("CF_USE_ECC", "Verified", "Spare ECC checking and correction enabled"),
    0x02: ("UNKNOWN_0x02", "Unverified", "Present in default 0x22/0x2B flag values; meaning unverified in reference sources"),
    0x04: ("UNKNOWN_0x04", "Unverified", "Meaning unverified in reference sources"),
    0x08: ("CF_BAD_BLOCK", "Verified", "Bad block handling supported"),
    0x10: ("CF_ERASE_ZEROES", "Verified", "Erased flash polarity is 0x00 instead of 0xFF"),
    0x20: ("UNKNOWN_0x20", "Unverified", "Present in default 0x22/0x2B flag values; meaning unverified in reference sources"),
    0x40: ("UNKNOWN_0x40", "Unverified", "Meaning unverified in reference sources"),
    0x80: ("UNKNOWN_0x80", "Unverified", "Meaning unverified in reference sources"),
}

CF_USE_ECC = 0x01
CF_BAD_BLOCK = 0x08
CF_ERASE_ZEROES = 0x10

# FAT entry bitmasks and sentinel values (verified across all four repos)
FAT_ALLOCATED_BIT = 0x80000000
FAT_LINK_MASK = 0x7FFFFFFF
FAT_FREE = 0x7FFFFFFF
FAT_EOC = 0xFFFFFFFF
FAT_BAD_CLUSTER = 0xFFFFFFFD

# Directory entry mode flags (ps2sdk libmc-common.h, sd2psXtd, PCSX2 MemoryCardFolder.h)
# Format: bitmask -> (short_name, sdk_name, verification_status, description)
DIR_MODE_FLAGS: dict[int, tuple[str, str, str, str]] = {
    0x0001: ("READABLE", "sceMcFileAttrReadable", "Verified", "Entry may be read"),
    0x0002: ("WRITABLE", "sceMcFileAttrWriteable", "Verified", "Entry may be written or deleted"),
    0x0004: ("EXECUTABLE", "sceMcFileAttrExecutable", "Verified", "Executable or directory search permission"),
    0x0008: ("COPY_PROHIBIT", "sceMcFileAttrDupProhibit", "Verified", "Copy protection enabled"),
    0x0010: ("FILE", "sceMcFileAttrFile", "Verified", "Regular file entry"),
    0x0020: ("SUBDIR", "sceMcFileAttrSubdir", "Verified", "Subdirectory entry"),
    0x0040: ("CREATE_DIR", "sceMcFileCreateDir", "Verified", "Internal directory creation flag"),
    0x0080: ("CLOSED", "sceMcFileAttrClosed", "Verified", "File cleanly closed; cleared while write is active"),
    0x0100: ("UNKNOWN_0x0100", "Mode_Unknown0x0100", "Unverified", "Unverified mode bit (labeled Mode_Unknown0x0100 in PCSX2)"),
    0x0200: ("CREATE_FILE", "sceMcFileCreateFile", "Verified", "Internal file creation flag (O_CREAT equivalent)"),
    0x0400: ("CREATED_0x0400", "sceMcFile0400", "Verified", "Creation marker set on created file and directory entries"),
    0x0800: ("PDA_EXEC", "sceMcFileAttrPDAExec", "Verified", "PocketStation / PDA application marker"),
    0x1000: ("PS1_DATA", "sceMcFileAttrPS1", "Verified", "PlayStation 1 format data marker"),
    0x2000: ("HIDDEN", "sceMcFileAttrHidden", "Verified", "Hidden from normal McGetDir directory listings"),
    0x4000: ("UNKNOWN_0x4000", "Mode_Unknown0x4000", "Unverified", "Unverified mode bit (labeled Mode_Unknown0x4000 in PCSX2)"),
    0x8000: ("EXISTS", "sceMcFileAttrExists", "Verified", "Entry exists / slot is active"),
}

MODE_READABLE = 0x0001
MODE_WRITABLE = 0x0002
MODE_EXECUTABLE = 0x0004
MODE_COPY_PROHIBIT = 0x0008
MODE_FILE = 0x0010
MODE_SUBDIR = 0x0020
MODE_CLOSED = 0x0080
MODE_HIDDEN = 0x2000
MODE_EXISTS = 0x8000

EMPTY_FILE_CLUSTER = 0xFFFFFFFF

# ECC XOR lookup table (256 bytes)
# Verified identically in ps2sdk/iop/memorycard/mcman/src/main.c (mcman_xortable)
# and ffgriever-pl/Memory-Card-Annihilator/MCA/iop/formatter.c (xortable).
MCMAN_XORTABLE: tuple[int, ...] = (
    0x00, 0x87, 0x96, 0x11, 0xA5, 0x22, 0x33, 0xB4,
    0xB4, 0x33, 0x22, 0xA5, 0x11, 0x96, 0x87, 0x00,
    0xC3, 0x44, 0x55, 0xD2, 0x66, 0xE1, 0xF0, 0x77,
    0x77, 0xF0, 0xE1, 0x66, 0xD2, 0x55, 0x44, 0xC3,
    0xD2, 0x55, 0x44, 0xC3, 0x77, 0xF0, 0xE1, 0x66,
    0x66, 0xE1, 0xF0, 0x77, 0xC3, 0x44, 0x55, 0xD2,
    0x11, 0x96, 0x87, 0x00, 0xB4, 0x33, 0x22, 0xA5,
    0xA5, 0x22, 0x33, 0xB4, 0x00, 0x87, 0x96, 0x11,
    0xE1, 0x66, 0x77, 0xF0, 0x44, 0xC3, 0xD2, 0x55,
    0x55, 0xD2, 0xC3, 0x44, 0xF0, 0x77, 0x66, 0xE1,
    0x22, 0xA5, 0xB4, 0x33, 0x87, 0x00, 0x11, 0x96,
    0x96, 0x11, 0x00, 0x87, 0x33, 0xB4, 0xA5, 0x22,
    0x33, 0xB4, 0xA5, 0x22, 0x96, 0x11, 0x00, 0x87,
    0x87, 0x00, 0x11, 0x96, 0x22, 0xA5, 0xB4, 0x33,
    0xF0, 0x77, 0x66, 0xE1, 0x55, 0xD2, 0xC3, 0x44,
    0x44, 0xC3, 0xD2, 0x55, 0xE1, 0x66, 0x77, 0xF0,
    0xF0, 0x77, 0x66, 0xE1, 0x55, 0xD2, 0xC3, 0x44,
    0x44, 0xC3, 0xD2, 0x55, 0xE1, 0x66, 0x77, 0xF0,
    0x33, 0xB4, 0xA5, 0x22, 0x96, 0x11, 0x00, 0x87,
    0x87, 0x00, 0x11, 0x96, 0x22, 0xA5, 0xB4, 0x33,
    0x22, 0xA5, 0xB4, 0x33, 0x87, 0x00, 0x11, 0x96,
    0x96, 0x11, 0x00, 0x87, 0x33, 0xB4, 0xA5, 0x22,
    0xE1, 0x66, 0x77, 0xF0, 0x44, 0xC3, 0xD2, 0x55,
    0x55, 0xD2, 0xC3, 0x44, 0xF0, 0x77, 0x66, 0xE1,
    0x11, 0x96, 0x87, 0x00, 0xB4, 0x33, 0x22, 0xA5,
    0xA5, 0x22, 0x33, 0xB4, 0x00, 0x87, 0x96, 0x11,
    0xD2, 0x55, 0x44, 0xC3, 0x77, 0xF0, 0xE1, 0x66,
    0x66, 0xE1, 0xF0, 0x77, 0xC3, 0x44, 0x55, 0xD2,
    0xC3, 0x44, 0x55, 0xD2, 0x66, 0xE1, 0xF0, 0x77,
    0x77, 0xF0, 0xE1, 0x66, 0xD2, 0x55, 0x44, 0xC3,
    0x00, 0x87, 0x96, 0x11, 0xA5, 0x22, 0x33, 0xB4,
    0xB4, 0x33, 0x22, 0xA5, 0x11, 0x96, 0x87, 0x00,
)
