"""Read-only structural and logical parser for PlayStation 2 MCFS images.

Every offset, field size, endianness, and interpretation is derived from the
four primary reference repositories (ps2sdk, sd2psXtd/firmware, PCSX2, and
Memory-Card-Annihilator). Unknown, unverified, and runtime-only fields are
explicitly marked.
"""

from __future__ import annotations

import datetime
import struct
from typing import Optional

from .constants import (
    ACTIVE_BAD_BLOCK_SCAN_LIMIT,
    BAD_BLOCK_LIST_COUNT,
    CARD_FLAGS,
    CARD_TYPES,
    CF_ERASE_ZEROES,
    DEFAULT_CLUSTER_SIZE,
    DEFAULT_PAGE_SIZE,
    DIR_ENTRY_NAME_SIZE,
    DIR_ENTRY_SIZE,
    DIR_MODE_FLAGS,
    EMPTY_FILE_CLUSTER,
    FAT_ALLOCATED_BIT,
    FAT_BAD_CLUSTER,
    FAT_ENTRIES_PER_CLUSTER,
    FAT_EOC,
    FAT_FREE,
    FAT_LINK_MASK,
    IFC_LIST_COUNT,
    MODE_CLOSED,
    MODE_EXISTS,
    MODE_FILE,
    MODE_HIDDEN,
    MODE_SUBDIR,
    SUPERBLOCK_CORE_SIZE,
    SUPERBLOCK_EXTENDED_SIZE,
    SUPERBLOCK_MAGIC,
)
from .ecc import scan_image_ecc
from .format_detector import detect_format
from .input_source import (
    ImageSource,
    logical_offset_for_page,
    physical_offset_for_logical_byte,
    physical_offset_for_page,
)
from .models import (
    AnalysisResult,
    BackupBlockAnalysis,
    ClusterChainInfo,
    ClusterChainStep,
    DateTimeValue,
    DirectoryEntryData,
    DirectoryNode,
    EccAnalysis,
    FatAnalysis,
    FatEntryInfo,
    FieldRecord,
    GeometryInfo,
    IfcClusterData,
    RegionInfo,
    SpaceSummary,
    StructureRecord,
    SuperblockData,
)
from .validator import determine_overall_status, validate_analysis


def _decode_ascii_field(raw: bytes) -> tuple[str, bool]:
    """Decode a fixed-length ASCII/Shift-JIS field up to first NUL byte."""
    nul_pos = raw.find(b"\x00")
    if nul_pos != -1:
        trimmed = raw[:nul_pos]
        nul_terminated = True
    else:
        trimmed = raw
        nul_terminated = False
    try:
        text = trimmed.decode("ascii")
    except UnicodeDecodeError:
        try:
            text = trimmed.decode("shift_jis")
        except UnicodeDecodeError:
            text = trimmed.decode("latin-1", errors="replace")
    return text, nul_terminated


def _decode_card_flags(flags: int) -> str:
    if flags == 0:
        return "0x00 (none)"
    parts: list[str] = []
    for bit, (name, status, _desc) in sorted(CARD_FLAGS.items()):
        if flags & bit:
            tag = name if status == "Verified" else f"{name}[Unverified]"
            parts.append(tag)
    return f"0x{flags:02X} ({' | '.join(parts)})"


def _decode_dir_mode(mode: int) -> tuple[list[str], str]:
    flags: list[str] = []
    display: list[str] = []
    for bit, (short_name, _sdk_name, status, _desc) in sorted(DIR_MODE_FLAGS.items()):
        if mode & bit:
            flags.append(short_name)
            display.append(short_name if status == "Verified" else f"{short_name}[Unverified]")
    summary = f"0x{mode:04X} ({' | '.join(display)})" if display else f"0x{mode:04X} (none)"
    return flags, summary


def _parse_datetime(raw: bytes) -> DateTimeValue:
    resv, sec, minute, hour, day, month, year = struct.unpack("<BBBBBBH", raw)
    return DateTimeValue(
        reserved=resv,
        second=sec,
        minute=minute,
        hour=hour,
        day=day,
        month=month,
        year=year,
        raw_bytes=raw,
    )


def _compute_ps2sdk_max_allocatable(
    clusters_per_card: int,
    alloc_offset: int,
    clusters_per_block: int,
    bad_block_list: list[int],
) -> Optional[int]:
    """Replicate ps2sdk mcman_setdevinfos() max_allocatable_clusters computation."""
    if clusters_per_card <= 0 or clusters_per_block <= 0 or alloc_offset >= clusters_per_card:
        return None
    # ps2sdk uses fixed-point multiply by 0x10624dd3 (~1/1000) then * 1000 + 1
    allocatable_cap = (clusters_per_card // 1000) * 1000 + 1
    active_bad = set(bad_block_list[:ACTIVE_BAD_BLOCK_SCAN_LIMIT])
    cluster_cnt = 0
    is_valid = True
    cur = alloc_offset
    while cluster_cnt < allocatable_cap and cur < clusters_per_card:
        if (cur % clusters_per_block == 0) or (cur == alloc_offset):
            block_idx = cur // clusters_per_block
            is_valid = block_idx not in active_bad
        if is_valid:
            cluster_cnt += 1
        cur += 1
    return cur - alloc_offset


def _parse_superblock(page0: bytes, full_tables: bool = False) -> SuperblockData:
    """Parse Page 0 into SuperblockData with full field-by-field hex metadata."""
    magic_raw = page0[0x000:0x01C]
    magic_valid = magic_raw == SUPERBLOCK_MAGIC
    magic_text, _ = _decode_ascii_field(magic_raw)

    version_raw = page0[0x01C:0x028]
    version_str, _ = _decode_ascii_field(version_raw)
    # ps2sdk checks byte[28]-'0' (major) and byte[30]-'0' (minor)
    v_major = (page0[0x1C] - 48) if 48 <= page0[0x1C] <= 57 else None
    v_minor = (page0[0x1E] - 48) if 48 <= page0[0x1E] <= 57 else None

    pagesize = struct.unpack_from("<h", page0, 0x028)[0]
    pages_per_cluster = struct.unpack_from("<H", page0, 0x02A)[0]
    blocksize = struct.unpack_from("<H", page0, 0x02C)[0]
    unused_0x2e = struct.unpack_from("<H", page0, 0x02E)[0]
    clusters_per_card = struct.unpack_from("<I", page0, 0x030)[0]
    alloc_offset = struct.unpack_from("<I", page0, 0x034)[0]
    alloc_end_raw = struct.unpack_from("<I", page0, 0x038)[0]
    rootdir_cluster = struct.unpack_from("<I", page0, 0x03C)[0]
    backup_block1 = struct.unpack_from("<I", page0, 0x040)[0]
    backup_block2 = struct.unpack_from("<I", page0, 0x044)[0]
    unused2_raw = page0[0x048:0x050]
    ifc_list = list(struct.unpack_from("<32I", page0, 0x050))
    bad_block_list = list(struct.unpack_from("<32i", page0, 0x0D0))

    # Version 1.1 alloc_end adjustment verified in ps2sdk mcman_setdevinfos()
    clusters_per_block = (blocksize // pages_per_cluster) if pages_per_cluster > 0 else 0
    alloc_end_effective = alloc_end_raw
    v11_adjusted = False
    if v_major == 1 and v_minor == 1 and clusters_per_block > 0:
        if clusters_per_block * backup_block2 == alloc_end_raw and alloc_end_raw > alloc_offset:
            alloc_end_effective = (clusters_per_block * backup_block2) - alloc_offset
            v11_adjusted = True

    # Extended / runtime tail (0x150..0x17F)
    cardtype = page0[0x150]
    cardflags = page0[0x151]
    unused3_0x152 = struct.unpack_from("<H", page0, 0x152)[0]
    cluster_size_field = struct.unpack_from("<I", page0, 0x154)[0]
    fat_entries_field = struct.unpack_from("<I", page0, 0x158)[0]
    field_0x15c = struct.unpack_from("<I", page0, 0x15C)[0]
    cardform_field = struct.unpack_from("<i", page0, 0x160)[0]
    rootdir_cluster2_field = struct.unpack_from("<I", page0, 0x164)[0]
    unknown1_field = struct.unpack_from("<I", page0, 0x168)[0]
    unknown2_field = struct.unpack_from("<I", page0, 0x16C)[0]
    max_alloc_field = struct.unpack_from("<I", page0, 0x170)[0]
    unknown3_field = struct.unpack_from("<I", page0, 0x174)[0]
    unknown4_field = struct.unpack_from("<I", page0, 0x178)[0]
    unknown5_field = struct.unpack_from("<i", page0, 0x17C)[0]
    page0_tail_raw = page0[0x180:0x200]

    def _f(
        name: str,
        rel: int,
        size: int,
        interp: str,
        desc: str,
        byte_order: str = "Little-Endian",
        status: str = "Verified",
    ) -> FieldRecord:
        return FieldRecord(
            name=name,
            absolute_offset=rel,
            logical_offset=rel,
            relative_offset=rel,
            size=size,
            raw_bytes=page0[rel : rel + size],
            interpreted_value=interp,
            description=desc,
            byte_order=byte_order,
            verification_status=status,
        )

    fields: list[FieldRecord] = [
        _f(
            "magic",
            0x000,
            28,
            f"'{magic_text}' ({'VALID' if magic_valid else 'INVALID'})",
            "Superblock signature string; must equal 'Sony PS2 Memory Card Format ' (28 bytes).",
            byte_order="N/A (ASCII byte sequence)",
        ),
        _f(
            "version",
            0x01C,
            12,
            f"'{version_str}' (major={v_major}, minor={v_minor})",
            "MCFS format version string (typically '1.2.0.0'). ps2sdk rejects 1.0 and adjusts alloc_end for 1.1.",
            byte_order="N/A (ASCII byte sequence)",
        ),
        _f(
            "pagesize",
            0x028,
            2,
            f"{pagesize} bytes",
            "Logical data size of a single memory card page in bytes (normally 512; signed int16 in ps2sdk, uint16 in PCSX2/MCA).",
        ),
        _f(
            "pages_per_cluster",
            0x02A,
            2,
            str(pages_per_cluster),
            "Number of pages per cluster (normally 2 for 1024-byte clusters).",
        ),
        _f(
            "blocksize (pages_per_block)",
            0x02C,
            2,
            str(blocksize),
            "Number of pages per physical erase block (normally 16).",
        ),
        _f(
            "unused (unk1)",
            0x02E,
            2,
            f"0x{unused_0x2e:04X} ({unused_0x2e})",
            "Unused/unverified field; written as 0xFF00 by ps2sdk, sd2psXtd, and MCA.",
            status="Unverified / Unknown",
        ),
        _f(
            "clusters_per_card",
            0x030,
            4,
            f"{clusters_per_card:,} clusters",
            "Total number of physical clusters on the memory card (e.g., 8192 for an 8 MiB card).",
        ),
        _f(
            "alloc_offset",
            0x034,
            4,
            f"{alloc_offset} (0x{alloc_offset:X})",
            "Physical cluster index of the first allocatable data cluster (immediately after FAT clusters). FAT and directory clusters are relative to this value.",
        ),
        _f(
            "alloc_end",
            0x038,
            4,
            (
                f"{alloc_end_raw:,} (0x{alloc_end_raw:X}; v1.1 effective={alloc_end_effective:,})"
                if v11_adjusted
                else f"{alloc_end_raw:,} (0x{alloc_end_raw:X})"
            ),
            "End/count of allocatable cluster area relative to alloc_offset. ps2sdk notes field is largely unused on v1.2 and adjusts on v1.1.",
        ),
        _f(
            "rootdir_cluster",
            0x03C,
            4,
            f"{rootdir_cluster} (relative to alloc_offset; physical={alloc_offset + rootdir_cluster})",
            "Starting relative cluster of the root directory; must be 0 in ps2sdk and sd2psXtd.",
        ),
        _f(
            "backup_block1",
            0x040,
            4,
            f"Block {backup_block1} (0x{backup_block1:X})",
            "Erase block index used as backup storage during atomic erase-block programming (normally last erase block).",
        ),
        _f(
            "backup_block2",
            0x044,
            4,
            f"Block {backup_block2} (0x{backup_block2:X})",
            "Erase block index used as write-progress marker (normally second-to-last erase block; erased when clean).",
        ),
        _f(
            "unused2 (padding0x48)",
            0x048,
            8,
            "All zero" if all(b == 0 for b in unused2_raw) else "Non-zero reserved bytes",
            "Reserved/unused 8-byte padding between backup_block2 and ifc_list.",
            byte_order="N/A (raw bytes)",
            status="Unverified / Unknown",
        ),
    ]

    active_ifc = [(i, v) for i, v in enumerate(ifc_list) if v != 0 and v != 0xFFFFFFFF]
    fields.append(
        _f(
            "ifc_list[0..31]",
            0x050,
            128,
            (
                f"{len(active_ifc)} active IFC cluster(s): "
                + ", ".join(f"[{i}]={v}" for i, v in active_ifc)
                if active_ifc
                else "No active IFC clusters"
            ),
            "Array of 32 uint32 absolute physical cluster indices pointing to Indirect FAT Clusters (IFC).",
        )
    )
    for i, v in enumerate(ifc_list):
        if full_tables or (v != 0 and v != 0xFFFFFFFF):
            fields.append(
                _f(
                    f"ifc_list[{i}]",
                    0x050 + i * 4,
                    4,
                    f"Physical cluster {v} (0x{v:X})" if v not in (0, 0xFFFFFFFF) else f"0x{v:08X} (unused)",
                    f"Indirect FAT cluster pointer slot {i} (absolute physical cluster index).",
                )
            )

    active_bad = [(i, v) for i, v in enumerate(bad_block_list) if v != -1]
    fields.append(
        _f(
            "bad_block_list[0..31]",
            0x0D0,
            128,
            (
                f"{len(active_bad)} bad block(s): " + ", ".join(f"[{i}]={v}" for i, v in active_bad)
                if active_bad
                else "None (all 32 slots are -1 / 0xFFFFFFFF)"
            ),
            "Array of 32 int32 bad erase-block indices (-1 = unused). Note: ps2sdk and sd2psXtd active bad-block loops inspect only indices 0..15.",
        )
    )
    for i, v in enumerate(bad_block_list):
        if full_tables or v != -1:
            fields.append(
                _f(
                    f"bad_block_list[{i}]",
                    0x0D0 + i * 4,
                    4,
                    f"Erase block {v}" if v != -1 else "-1 (unused)",
                    f"Bad erase block entry slot {i}.",
                )
            )

    # Extended / runtime-derived tail (0x150..0x17F)
    cardtype_desc = CARD_TYPES.get(cardtype, f"Unknown ({cardtype})")
    fields.extend(
        [
            _f(
                "cardtype (extended tail)",
                0x150,
                1,
                f"{cardtype} - {cardtype_desc}",
                "Card type in PCSX2 superblock / ps2sdk MCDevInfo / MCA fmtMCHeader. Recomputed as 2 (PS2) on mount by ps2sdk.",
                byte_order="N/A (single byte)",
                status="Verified (Runtime/Extended Tail)",
            ),
            _f(
                "cardflags (extended tail)",
                0x151,
                1,
                _decode_card_flags(cardflags),
                "Physical card flags bitmask (0x01=CF_USE_ECC, 0x08=CF_BAD_BLOCK, 0x10=CF_ERASE_ZEROES; other bits unverified). Runtime-derived on mount in ps2sdk.",
                byte_order="N/A (single byte)",
                status="Verified (Runtime/Extended Tail)",
            ),
            _f(
                "unused3 (unk2, extended tail)",
                0x152,
                2,
                f"0x{unused3_0x152:04X} ({unused3_0x152})",
                "Padding in MCDevInfo / MCA fmtMCHeader tail (normally 0x0000).",
                status="Unverified / Unknown",
            ),
            _f(
                "cluster_size (extended tail)",
                0x154,
                4,
                f"{cluster_size_field} bytes",
                "Runtime/formatter cluster size in bytes (normally 1024). Recomputed on mount by ps2sdk.",
                status="Verified (Runtime/Extended Tail)",
            ),
            _f(
                "FATentries_per_cluster (extended tail)",
                0x158,
                4,
                f"{fat_entries_field} (0x{fat_entries_field:X})",
                "FAT entries per cluster (normally 256 / 0x100; labeled unk3 in MCA). Recomputed on mount by ps2sdk.",
                status="Verified (Runtime/Extended Tail)",
            ),
            _f(
                "clusters_per_block / size_in_megs (extended tail)",
                0x15C,
                4,
                f"{field_0x15c} (0x{field_0x15c:X})",
                "Cross-repo difference: ps2sdk MCDevInfo stores clusters_per_block here, whereas MCA fmtMCHeader writes size_in_megs. Recomputed on mount by ps2sdk.",
                status="Verified (Runtime/Extended Tail)",
            ),
            _f(
                "cardform / unk4 (extended tail)",
                0x160,
                4,
                f"{cardform_field} (0x{cardform_field & 0xFFFFFFFF:08X})",
                "Runtime cardform status in ps2sdk MCDevInfo; written as 0xFFFFFFFF (unk4) by MCA formatter.",
                status="Verified (Runtime/Extended Tail)",
            ),
            _f(
                "rootdir_cluster2 (extended tail)",
                0x164,
                4,
                f"{rootdir_cluster2_field} (0x{rootdir_cluster2_field:08X})",
                "Runtime copy of rootdir_cluster in ps2sdk MCDevInfo; part of zeroed unk5 in MCA.",
                status="Verified (Runtime/Extended Tail)",
            ),
            _f(
                "unknown1 (extended tail)",
                0x168,
                4,
                f"0x{unknown1_field:08X} ({unknown1_field})",
                "Unknown/unverified field in MCDevInfo (zeroed on mount by ps2sdk).",
                status="Unverified / Unknown",
            ),
            _f(
                "unknown2 (extended tail)",
                0x16C,
                4,
                f"0x{unknown2_field:08X} ({unknown2_field})",
                "Unknown/unverified field in MCDevInfo (zeroed on mount by ps2sdk).",
                status="Unverified / Unknown",
            ),
            _f(
                "max_allocatable_clusters / max_used (extended tail)",
                0x170,
                4,
                f"{max_alloc_field:,} (0x{max_alloc_field:X})",
                "Runtime-derived max_allocatable_clusters in ps2sdk; written as ~97% of clusters_on_card (max_used) by MCA.",
                status="Verified (Runtime/Extended Tail)",
            ),
            _f(
                "unknown3 (extended tail)",
                0x174,
                4,
                f"0x{unknown3_field:08X} ({unknown3_field})",
                "Unknown/unverified field in MCDevInfo / MCA unk6[0..3].",
                status="Unverified / Unknown",
            ),
            _f(
                "unknown4 (extended tail)",
                0x178,
                4,
                f"0x{unknown4_field:08X} ({unknown4_field})",
                "Unknown/unverified field in MCDevInfo / MCA unk6[4..7].",
                status="Unverified / Unknown",
            ),
            _f(
                "unknown5 (extended tail)",
                0x17C,
                4,
                f"{unknown5_field} (0x{unknown5_field & 0xFFFFFFFF:08X})",
                "Unknown/unverified field in MCDevInfo (set to -1 / 0xFFFFFFFF by ps2sdk and MCA unk7).",
                status="Unverified / Unknown",
            ),
            _f(
                "page0_unallocated_tail",
                0x180,
                128,
                (
                    f"Uniform 0x{page0_tail_raw[0]:02X}"
                    if page0_tail_raw and all(b == page0_tail_raw[0] for b in page0_tail_raw)
                    else "Contains non-uniform bytes"
                ),
                "Remainder of Page 0 beyond MCDevInfo (0x180..0x1FF). Not used by MCFS superblock.",
                byte_order="N/A (raw bytes)",
                status="Unverified / Unknown",
            ),
        ]
    )

    sb_struct = StructureRecord(
        name="Superblock (Page 0)",
        category="superblock",
        absolute_offset=0,
        logical_offset=0,
        size=DEFAULT_PAGE_SIZE,
        byte_order="Little-Endian (multi-byte integers)",
        verification_status="Verified (0x000..0x14F core; 0x150..0x17F runtime/extended tail)",
        notes=[
            "Authoritative on-media superblock is bytes 0x000..0x14F (336 bytes) per ps2sdk mcman_setdevinfos() and sd2psXtd.",
            "Bytes 0x150..0x17F correspond to the in-memory MCDevInfo / MCA fmtMCHeader tail and are recomputed on mount by ps2sdk.",
        ],
        fields=fields,
    )

    return SuperblockData(
        magic_raw=magic_raw,
        magic_valid=magic_valid,
        version_raw=version_raw,
        version_str=version_str,
        version_major=v_major,
        version_minor=v_minor,
        pagesize=pagesize,
        pages_per_cluster=pages_per_cluster,
        blocksize=blocksize,
        unused_0x2e=unused_0x2e,
        clusters_per_card=clusters_per_card,
        alloc_offset=alloc_offset,
        alloc_end_raw=alloc_end_raw,
        alloc_end_effective=alloc_end_effective,
        v11_alloc_end_adjusted=v11_adjusted,
        rootdir_cluster=rootdir_cluster,
        backup_block1=backup_block1,
        backup_block2=backup_block2,
        unused2_raw=unused2_raw,
        ifc_list=ifc_list,
        bad_block_list=bad_block_list,
        cardtype=cardtype,
        cardflags=cardflags,
        unused3_0x152=unused3_0x152,
        cluster_size_field=cluster_size_field,
        fat_entries_per_cluster_field=fat_entries_field,
        field_0x15c=field_0x15c,
        cardform_field=cardform_field,
        rootdir_cluster2_field=rootdir_cluster2_field,
        unknown1_field=unknown1_field,
        unknown2_field=unknown2_field,
        max_allocatable_clusters_field=max_alloc_field,
        unknown3_field=unknown3_field,
        unknown4_field=unknown4_field,
        unknown5_field=unknown5_field,
        page0_tail_raw=page0_tail_raw,
        structure=sb_struct,
    )


def _analyse_backup_blocks(
    source: ImageSource,
    sb: SuperblockData,
    geom: GeometryInfo,
) -> BackupBlockAnalysis:
    """Inspect backup_block1 and backup_block2 state (strictly read-only)."""
    b1 = sb.backup_block1
    b2 = sb.backup_block2
    erase_byte = geom.erase_byte
    erase_u32 = 0x00000000 if erase_byte == 0x00 else 0xFFFFFFFF

    if geom.total_blocks_declared <= 0 or b2 >= geom.total_blocks_declared:
        return BackupBlockAnalysis(
            backup_block1=b1,
            backup_block2=b2,
            state="out_of_range",
            marker1_raw=None,
            marker2_raw=None,
            target_block=None,
            backup_block1_non_erased_pages=0,
            backup_block1_total_pages=geom.pages_per_block,
            structure=None,
        )

    b2_page0 = b2 * geom.pages_per_block
    b2_page1 = b2_page0 + 1
    p0_data, _ = source.read_logical_page(b2_page0, geom.physical_page_size, geom.logical_page_size)
    p1_data, _ = source.read_logical_page(b2_page1, geom.physical_page_size, geom.logical_page_size)

    if len(p0_data) < 4 or len(p1_data) < 4:
        return BackupBlockAnalysis(
            backup_block1=b1,
            backup_block2=b2,
            state="unreadable",
            marker1_raw=None,
            marker2_raw=None,
            target_block=None,
            backup_block1_non_erased_pages=0,
            backup_block1_total_pages=geom.pages_per_block,
            structure=None,
        )

    m1_raw = struct.unpack_from("<I", p0_data, 0)[0]
    m2_raw = struct.unpack_from("<I", p1_data, 0)[0]

    # Follow ps2sdk mcman_checkBackupBlocks() logic
    v1 = 0xFFFFFFFF if (erase_byte == 0x00 and m1_raw == 0) else m1_raw
    if v1 != 0xFFFFFFFF:
        v1 &= ~0x80000000
    v2 = 0xFFFFFFFF if (erase_byte == 0x00 and m2_raw == 0) else m2_raw
    if v2 != 0xFFFFFFFF:
        v2 &= ~0x80000000

    target_block: Optional[int] = None
    if v1 == 0xFFFFFFFF and v2 == 0xFFFFFFFF:
        state = "clean"
    elif v1 != 0xFFFFFFFF and v2 == 0xFFFFFFFF:
        state = "incomplete_backup"
        target_block = v1
    else:
        state = "recovery_pending"
        target_block = v1 if v1 != 0xFFFFFFFF else None

    # Count non-erased pages in backup_block1
    b1_non_erased = 0
    erased_page = bytes((erase_byte,)) * geom.logical_page_size
    if b1 < geom.total_blocks_declared:
        b1_start_page = b1 * geom.pages_per_block
        for i in range(geom.pages_per_block):
            pdata, _ = source.read_logical_page(b1_start_page + i, geom.physical_page_size, geom.logical_page_size)
            if pdata and pdata != erased_page:
                b1_non_erased += 1

    b2_phys_off = physical_offset_for_page(b2_page0, geom.physical_page_size)
    b2_log_off = logical_offset_for_page(b2_page0, geom.logical_page_size)
    p1_phys_off = physical_offset_for_page(b2_page1, geom.physical_page_size)
    p1_log_off = logical_offset_for_page(b2_page1, geom.logical_page_size)

    fields = [
        FieldRecord(
            name="marker1 (backup_block2 page 0 word 0)",
            absolute_offset=b2_phys_off,
            logical_offset=b2_log_off,
            relative_offset=0,
            size=4,
            raw_bytes=p0_data[:4],
            interpreted_value=(
                f"0x{m1_raw:08X} (erased / clean)"
                if m1_raw == erase_u32
                else f"0x{m1_raw:08X} (target erase block {m1_raw & 0x7FFFFFFF}, active_bit={(m1_raw >> 31) & 1})"
            ),
            description="Write-progress marker 1 written before staging target block into backup_block1.",
            byte_order="Little-Endian",
            verification_status="Verified",
        ),
        FieldRecord(
            name="marker2 (backup_block2 page 1 word 0)",
            absolute_offset=p1_phys_off,
            logical_offset=p1_log_off,
            relative_offset=geom.logical_page_size,
            size=4,
            raw_bytes=p1_data[:4],
            interpreted_value=(
                f"0x{m2_raw:08X} (erased)"
                if m2_raw == erase_u32
                else f"0x{m2_raw:08X} (backup staged; recovery pending for target block {target_block})"
            ),
            description="Write-progress marker 2 written after backup_block1 staging completes and before target block erase.",
            byte_order="Little-Endian",
            verification_status="Verified",
        ),
    ]

    struct_rec = StructureRecord(
        name=f"Backup Block 2 Write-Progress Markers (Block {b2})",
        category="backup_block",
        absolute_offset=b2_phys_off,
        logical_offset=b2_log_off,
        size=geom.logical_page_size * 2,
        byte_order="Little-Endian",
        verification_status="Verified",
        notes=[
            f"Backup state: {state}. backup_block1 (Block {b1}) has {b1_non_erased}/{geom.pages_per_block} non-erased page(s).",
            "Strictly read-only inspection: recovery is never performed by MCFS Analyser.",
        ],
        fields=fields,
    )

    return BackupBlockAnalysis(
        backup_block1=b1,
        backup_block2=b2,
        state=state,
        marker1_raw=m1_raw,
        marker2_raw=m2_raw,
        target_block=target_block,
        backup_block1_non_erased_pages=b1_non_erased,
        backup_block1_total_pages=geom.pages_per_block,
        structure=struct_rec,
    )


def _classify_fat_value(raw_val: int, alloc_end: int) -> tuple[str, Optional[int]]:
    """Classify a 32-bit FAT entry value per ps2sdk / sd2psXtd / PCSX2 / MCA."""
    if raw_val == FAT_FREE:
        return "free_clean", None
    if (raw_val & FAT_ALLOCATED_BIT) == 0:
        # Non-negative signed 32-bit value: treated as free by mcman_findfree2 (stale deleted link)
        return "free_stale", raw_val
    if raw_val == FAT_EOC:
        return "allocated_eoc", None
    if raw_val == FAT_BAD_CLUSTER:
        return "bad_cluster", None
    next_rel = raw_val & FAT_LINK_MASK
    if 0 <= next_rel < alloc_end:
        return "allocated_link", next_rel
    return "invalid_reference", next_rel


def _parse_ifc_and_fat(
    source: ImageSource,
    sb: SuperblockData,
    geom: GeometryInfo,
    full_tables: bool = False,
) -> FatAnalysis:
    """Parse two-level Indirect FAT Clusters (IFC) and Direct FAT Clusters."""
    fat_analysis = FatAnalysis()
    seen_fat_clusters: set[int] = set()
    dup_fat_clusters: set[int] = set()

    # Step 1: Parse every active IFC cluster in superblock.ifc_list
    indirect_to_fat_cluster: dict[int, int] = {}

    for ifc_idx, phys_ifc_cluster in enumerate(sb.ifc_list):
        if phys_ifc_cluster == 0 or phys_ifc_cluster == 0xFFFFFFFF:
            continue
        if phys_ifc_cluster >= geom.clusters_per_card:
            fat_analysis.invalid_ifc_pointers.append((ifc_idx, -1, phys_ifc_cluster))
            continue

        ifc_log_off = phys_ifc_cluster * geom.cluster_size
        ifc_phys_off = physical_offset_for_logical_byte(
            ifc_log_off, geom.physical_page_size, geom.logical_page_size
        )
        raw_cluster = source.read_cluster(
            phys_ifc_cluster, geom.pages_per_cluster, geom.physical_page_size, geom.logical_page_size
        )
        if len(raw_cluster) < geom.cluster_size:
            continue

        entries = list(struct.unpack_from(f"<{FAT_ENTRIES_PER_CLUSTER}I", raw_cluster, 0))
        active_fat: list[tuple[int, int]] = []
        fields: list[FieldRecord] = []

        for indirect_off, fat_phys_cluster in enumerate(entries):
            is_unused = fat_phys_cluster in (0xFFFFFFFF, 0x00000000)
            rel_byte = indirect_off * 4
            entry_log = ifc_log_off + rel_byte
            entry_phys = physical_offset_for_logical_byte(
                entry_log, geom.physical_page_size, geom.logical_page_size
            )
            if not is_unused:
                indirect_index = ifc_idx * FAT_ENTRIES_PER_CLUSTER + indirect_off
                active_fat.append((indirect_off, fat_phys_cluster))
                if fat_phys_cluster >= geom.clusters_per_card:
                    fat_analysis.invalid_ifc_pointers.append((ifc_idx, indirect_off, fat_phys_cluster))
                else:
                    if fat_phys_cluster in seen_fat_clusters:
                        dup_fat_clusters.add(fat_phys_cluster)
                    seen_fat_clusters.add(fat_phys_cluster)
                    indirect_to_fat_cluster[indirect_index] = fat_phys_cluster

            if full_tables or not is_unused:
                if is_unused:
                    interp = f"0x{fat_phys_cluster:08X} (unused)"
                elif fat_phys_cluster >= geom.clusters_per_card:
                    interp = f"Physical cluster {fat_phys_cluster} (OUT OF RANGE >= {geom.clusters_per_card})"
                else:
                    interp = f"Physical FAT cluster {fat_phys_cluster} (0x{fat_phys_cluster:X})"
                fields.append(
                    FieldRecord(
                        name=f"ifc_entry[{indirect_off}]",
                        absolute_offset=entry_phys,
                        logical_offset=entry_log,
                        relative_offset=rel_byte,
                        size=4,
                        raw_bytes=raw_cluster[rel_byte : rel_byte + 4],
                        interpreted_value=interp,
                        description=(
                            f"Absolute physical cluster index of Direct FAT cluster for indirect index "
                            f"{ifc_idx * FAT_ENTRIES_PER_CLUSTER + indirect_off}."
                        ),
                        byte_order="Little-Endian",
                        verification_status="Verified",
                    )
                )

        ifc_struct = StructureRecord(
            name=f"Indirect FAT Cluster (IFC[{ifc_idx}], Physical Cluster {phys_ifc_cluster})",
            category="ifc",
            absolute_offset=ifc_phys_off,
            logical_offset=ifc_log_off,
            size=geom.cluster_size,
            byte_order="Little-Endian",
            verification_status="Verified",
            notes=[
                f"Active FAT cluster pointers: {len(active_fat)} / {FAT_ENTRIES_PER_CLUSTER}.",
                "Each 4-byte entry stores an absolute physical cluster index of a Direct FAT cluster.",
            ],
            fields=fields,
        )
        fat_analysis.ifc_clusters.append(
            IfcClusterData(
                ifc_index=ifc_idx,
                physical_cluster=phys_ifc_cluster,
                physical_offset=ifc_phys_off,
                logical_offset=ifc_log_off,
                entries=entries,
                active_fat_clusters=active_fat,
                structure=ifc_struct,
            )
        )

    fat_analysis.duplicate_fat_cluster_pointers = sorted(dup_fat_clusters)

    # Step 2: Read Direct FAT clusters and build logical FAT map
    alloc_end = sb.alloc_end_effective
    for indirect_index in sorted(indirect_to_fat_cluster.keys()):
        fat_phys_cluster = indirect_to_fat_cluster[indirect_index]
        fat_log_off = fat_phys_cluster * geom.cluster_size
        fat_phys_off = physical_offset_for_logical_byte(
            fat_log_off, geom.physical_page_size, geom.logical_page_size
        )
        fat_analysis.fat_cluster_locations.append(
            (indirect_index, fat_phys_cluster, fat_phys_off, fat_log_off)
        )

        raw_fat = source.read_cluster(
            fat_phys_cluster, geom.pages_per_cluster, geom.physical_page_size, geom.logical_page_size
        )
        if len(raw_fat) < geom.cluster_size:
            continue

        values = struct.unpack_from(f"<{FAT_ENTRIES_PER_CLUSTER}I", raw_fat, 0)
        for fat_off, raw_val in enumerate(values):
            rel_cluster = indirect_index * FAT_ENTRIES_PER_CLUSTER + fat_off
            if rel_cluster >= alloc_end:
                continue
            rel_byte = fat_off * 4
            entry_log = fat_log_off + rel_byte
            entry_phys = physical_offset_for_logical_byte(
                entry_log, geom.physical_page_size, geom.logical_page_size
            )
            state, next_cl = _classify_fat_value(raw_val, alloc_end)
            fat_analysis.entries[rel_cluster] = FatEntryInfo(
                relative_cluster=rel_cluster,
                physical_cluster=sb.alloc_offset + rel_cluster,
                fat_cluster=fat_phys_cluster,
                fat_offset=fat_off,
                entry_physical_offset=entry_phys,
                entry_logical_offset=entry_log,
                raw_bytes=raw_fat[rel_byte : rel_byte + 4],
                raw_value=raw_val,
                state=state,
                next_cluster=next_cl,
            )

    # Step 3: Compute space accounting
    allocated = 0
    free_clean = 0
    free_stale = 0
    bad_cl = 0
    invalid_cl = 0
    unmapped = 0

    for rel_cluster in range(alloc_end):
        info = fat_analysis.entries.get(rel_cluster)
        if info is None:
            unmapped += 1
        elif info.state in ("allocated_link", "allocated_eoc"):
            allocated += 1
        elif info.state == "free_clean":
            free_clean += 1
        elif info.state == "free_stale":
            free_stale += 1
        elif info.state == "bad_cluster":
            bad_cl += 1
        else:
            invalid_cl += 1

    total_free = free_clean + free_stale
    util = (allocated / alloc_end * 100.0) if alloc_end > 0 else 0.0
    fat_analysis.space = SpaceSummary(
        total_allocatable_clusters=alloc_end,
        total_allocatable_bytes=alloc_end * geom.cluster_size,
        allocated_clusters=allocated,
        allocated_bytes=allocated * geom.cluster_size,
        free_clean_clusters=free_clean,
        free_stale_clusters=free_stale,
        total_free_clusters=total_free,
        total_free_bytes=total_free * geom.cluster_size,
        bad_clusters=bad_cl,
        bad_bytes=bad_cl * geom.cluster_size,
        invalid_fat_entries=invalid_cl,
        unmapped_clusters=unmapped,
        utilization_percent=util,
    )
    return fat_analysis


def _trace_chain(
    fat: FatAnalysis,
    sb: SuperblockData,
    start_rel_cluster: int,
    owner_path: str,
    owner_type: str,
) -> ClusterChainInfo:
    """Safely trace a FAT cluster chain with cycle and bounds protection."""
    if owner_type == "file" and start_rel_cluster == EMPTY_FILE_CLUSTER:
        return ClusterChainInfo(
            owner_path=owner_path,
            owner_type=owner_type,
            start_relative_cluster=start_rel_cluster,
            steps=[],
            termination_status="empty_file",
        )

    alloc_end = sb.alloc_end_effective
    chain = ClusterChainInfo(
        owner_path=owner_path,
        owner_type=owner_type,
        start_relative_cluster=start_rel_cluster,
    )
    visited: set[int] = set()
    cur = start_rel_cluster
    max_steps = max(alloc_end, 1)

    while len(chain.steps) <= max_steps:
        if cur < 0 or cur >= alloc_end:
            chain.termination_status = "out_of_range"
            break
        if cur in visited:
            chain.termination_status = "cycle"
            chain.cycle_target = cur
            break
        visited.add(cur)

        entry = fat.entries.get(cur)
        if entry is None:
            chain.steps.append(
                ClusterChainStep(
                    relative_cluster=cur,
                    physical_cluster=sb.alloc_offset + cur,
                    fat_value=None,
                    fat_entry_physical_offset=None,
                    fat_entry_raw_bytes=b"",
                )
            )
            chain.termination_status = "unmapped_fat"
            break

        chain.steps.append(
            ClusterChainStep(
                relative_cluster=cur,
                physical_cluster=entry.physical_cluster,
                fat_value=entry.raw_value,
                fat_entry_physical_offset=entry.entry_physical_offset,
                fat_entry_raw_bytes=entry.raw_bytes,
            )
        )

        if entry.state == "allocated_eoc":
            chain.termination_status = "eoc"
            break
        if entry.state == "allocated_link" and entry.next_cluster is not None:
            cur = entry.next_cluster
            continue
        if entry.state in ("free_clean", "free_stale"):
            chain.termination_status = "free_entry"
            break
        if entry.state == "bad_cluster":
            chain.termination_status = "bad_cluster"
            break
        chain.termination_status = "out_of_range"
        break

    return chain


def _parse_directory_entry(
    raw: bytes,
    entry_index: int,
    rel_cluster: int,
    phys_cluster: int,
    phys_offset: int,
    log_offset: int,
    parent_path: str,
) -> DirectoryEntryData:
    """Parse a single 512-byte McFsEntry directory structure with field hex records."""
    mode = struct.unpack_from("<H", raw, 0x000)[0]
    unused_0x02 = struct.unpack_from("<H", raw, 0x002)[0]
    length = struct.unpack_from("<I", raw, 0x004)[0]
    created = _parse_datetime(raw[0x008:0x010])
    cluster = struct.unpack_from("<I", raw, 0x010)[0]
    dir_entry = struct.unpack_from("<I", raw, 0x014)[0]
    modified = _parse_datetime(raw[0x018:0x020])
    attr = struct.unpack_from("<I", raw, 0x020)[0]
    unused2_raw = raw[0x024:0x040]
    name_raw = raw[0x040:0x060]
    unused3_raw = raw[0x060:0x200]

    name, nul_terminated = _decode_ascii_field(name_raw)
    mode_flags, mode_summary = _decode_dir_mode(mode)
    exists = bool(mode & MODE_EXISTS)
    is_file = bool(mode & MODE_FILE)
    is_dir = bool(mode & MODE_SUBDIR)
    is_closed = bool(mode & MODE_CLOSED)
    is_hidden = bool(mode & MODE_HIDDEN)
    is_dot_entry = name in (".", "..")

    if parent_path == "/":
        if is_dot_entry:
            full_path = f"/{name}"
        else:
            full_path = f"/{name}" if name else f"/<unnamed_slot_{entry_index}>"
    else:
        if is_dot_entry:
            full_path = f"{parent_path}/{name}"
        else:
            full_path = f"{parent_path}/{name}" if name else f"{parent_path}/<unnamed_slot_{entry_index}>"

    def _f(
        fname: str,
        rel: int,
        size: int,
        interp: str,
        desc: str,
        byte_order: str = "Little-Endian",
        status: str = "Verified",
    ) -> FieldRecord:
        return FieldRecord(
            name=fname,
            absolute_offset=phys_offset + rel,
            logical_offset=log_offset + rel,
            relative_offset=rel,
            size=size,
            raw_bytes=raw[rel : rel + size],
            interpreted_value=interp,
            description=desc,
            byte_order=byte_order,
            verification_status=status,
        )

    if is_dir:
        length_interp = f"{length} directory entries"
        length_desc = "Number of directory entry slots in this directory (including '.' and '..')."
    else:
        length_interp = f"{length:,} bytes"
        length_desc = "Logical file size in bytes."

    if is_dot_entry:
        cluster_interp = f"{cluster} (0x{cluster:08X}; parent/back-reference relative cluster)"
        cluster_desc = "For '.' and '..' entries, stores parent/grandparent directory relative cluster back-reference."
    elif cluster == EMPTY_FILE_CLUSTER:
        cluster_interp = "0xFFFFFFFF (-1; empty / unallocated file)"
        cluster_desc = "Starting relative cluster of file data; 0xFFFFFFFF indicates a newly created empty file."
    else:
        cluster_interp = f"{cluster} (relative to alloc_offset)"
        cluster_desc = "Starting relative cluster of file or subdirectory data (relative to superblock.alloc_offset)."

    fields = [
        _f(
            "mode",
            0x000,
            2,
            mode_summary,
            "Entry permission, type, and status bitmask (ps2sdk McFsEntry.mode / libmc-common.h).",
        ),
        _f(
            "unused (Reserve1)",
            0x002,
            2,
            f"0x{unused_0x02:04X} ({unused_0x02})",
            "Reserved 16-bit field returned as Reserve1 by McGetDir (high half of u32 mode in PCSX2).",
            status="Unverified / Unknown",
        ),
        _f("length", 0x004, 4, length_interp, length_desc),
        _f(
            "created (sceMcStDateTime)",
            0x008,
            8,
            f"{created.formatted()} (resv=0x{created.reserved:02X})",
            "Creation timestamp (8-byte sceMcStDateTime: resv, sec, min, hour, day, month, uint16 LE year).",
            byte_order="Mixed (6x uint8 + uint16 Little-Endian year)",
        ),
        _f("cluster", 0x010, 4, cluster_interp, cluster_desc),
        _f(
            "dir_entry",
            0x014,
            4,
            f"{dir_entry} (0x{dir_entry:08X})",
            "Directory entry index back-reference (primarily used by '.' and '..' entries to locate entry in parent).",
        ),
        _f(
            "modified (sceMcStDateTime)",
            0x018,
            8,
            f"{modified.formatted()} (resv=0x{modified.reserved:02X})",
            "Modification timestamp (8-byte sceMcStDateTime: resv, sec, min, hour, day, month, uint16 LE year).",
            byte_order="Mixed (6x uint8 + uint16 Little-Endian year)",
        ),
        _f(
            "attr",
            0x020,
            4,
            f"0x{attr:08X} ({attr})",
            "Application/private 32-bit attribute field.",
        ),
        _f(
            "unused2",
            0x024,
            28,
            "All zero" if all(b == 0 for b in unused2_raw) else "Contains non-zero bytes",
            "Reserved 28-byte padding (uint32[7] unused2 in ps2sdk McFsEntry).",
            byte_order="N/A (raw bytes)",
            status="Unverified / Unknown",
        ),
        _f(
            "name",
            0x040,
            DIR_ENTRY_NAME_SIZE,
            f"'{name}'" + ("" if nul_terminated else " (not NUL-terminated)"),
            "Fixed 32-byte entry name (ASCII / Shift-JIS; not always NUL-terminated if 32 characters long).",
            byte_order="N/A (ASCII / raw bytes)",
        ),
        _f(
            "unused3",
            0x060,
            416,
            (
                f"Uniform 0x{unused3_raw[0]:02X}"
                if all(b == unused3_raw[0] for b in unused3_raw)
                else "Contains non-uniform bytes"
            ),
            "Reserved 416-byte padding extending McFsEntry to 512 bytes.",
            byte_order="N/A (raw bytes)",
            status="Unverified / Unknown",
        ),
    ]

    status_tag = "ACTIVE" if exists else "INACTIVE/DELETED SLOT"
    struct_rec = StructureRecord(
        name=f"Directory Entry: {full_path} (slot {entry_index}, {status_tag})",
        category="directory_entry",
        absolute_offset=phys_offset,
        logical_offset=log_offset,
        size=DIR_ENTRY_SIZE,
        byte_order="Little-Endian (multi-byte integers)",
        verification_status="Verified",
        notes=[
            f"Located in relative cluster {rel_cluster} (physical cluster {phys_cluster}).",
            "Inactive slots are reported for structural slot-occupancy analysis only, not file recovery.",
        ]
        if not exists
        else [f"Located in relative cluster {rel_cluster} (physical cluster {phys_cluster})."],
        fields=fields,
    )

    return DirectoryEntryData(
        path=full_path,
        parent_path=parent_path,
        entry_index=entry_index,
        relative_cluster=rel_cluster,
        physical_cluster=phys_cluster,
        physical_offset=phys_offset,
        logical_offset=log_offset,
        mode=mode,
        mode_flags=mode_flags,
        unused_0x02=unused_0x02,
        length=length,
        created=created,
        cluster=cluster,
        dir_entry=dir_entry,
        modified=modified,
        attr=attr,
        unused2_raw=unused2_raw,
        name_raw=name_raw,
        name=name,
        name_nul_terminated=nul_terminated,
        unused3_raw=unused3_raw,
        exists=exists,
        is_file=is_file,
        is_dir=is_dir,
        is_dot_entry=is_dot_entry,
        is_closed=is_closed,
        is_hidden=is_hidden,
        structure=struct_rec,
    )


def _traverse_directory(
    source: ImageSource,
    sb: SuperblockData,
    geom: GeometryInfo,
    fat: FatAnalysis,
    dir_rel_cluster: int,
    dir_path: str,
    declared_length: Optional[int],
    visited_dirs: set[int],
    all_entries: list[DirectoryEntryData],
) -> DirectoryNode:
    """Recursively parse a directory's FAT chain and 512-byte McFsEntry records."""
    chain = _trace_chain(fat, sb, dir_rel_cluster, dir_path, "directory")
    fat.chains.append(chain)
    for step in chain.steps:
        fat.cluster_owners.setdefault(step.relative_cluster, []).append(dir_path)

    entries_per_cluster = geom.cluster_size // DIR_ENTRY_SIZE if geom.cluster_size >= DIR_ENTRY_SIZE else 2
    max_chain_entries = len(chain.steps) * entries_per_cluster

    # Read entry 0 first if declared_length is not yet known (root directory)
    effective_declared = declared_length
    dir_entries: list[DirectoryEntryData] = []
    subdirs: list[DirectoryNode] = []

    raw_clusters: list[tuple[int, int, bytes]] = []
    for step in chain.steps:
        cdata = source.read_cluster(
            step.physical_cluster, geom.pages_per_cluster, geom.physical_page_size, geom.logical_page_size
        )
        raw_clusters.append((step.relative_cluster, step.physical_cluster, cdata))

    def _read_entry_at(slot_idx: int) -> Optional[DirectoryEntryData]:
        cl_pos = slot_idx // entries_per_cluster
        in_cl = slot_idx % entries_per_cluster
        if cl_pos >= len(raw_clusters):
            return None
        rel_cl, phys_cl, cdata = raw_clusters[cl_pos]
        byte_in_cl = in_cl * DIR_ENTRY_SIZE
        raw_ent = cdata[byte_in_cl : byte_in_cl + DIR_ENTRY_SIZE]
        if len(raw_ent) < DIR_ENTRY_SIZE:
            return None
        log_off = phys_cl * geom.cluster_size + byte_in_cl
        phys_off = physical_offset_for_logical_byte(
            log_off, geom.physical_page_size, geom.logical_page_size
        )
        return _parse_directory_entry(
            raw=raw_ent,
            entry_index=slot_idx,
            rel_cluster=rel_cl,
            phys_cluster=phys_cl,
            phys_offset=phys_off,
            log_offset=log_off,
            parent_path=dir_path,
        )

    if max_chain_entries == 0:
        return DirectoryNode(
            path=dir_path,
            relative_cluster=dir_rel_cluster,
            declared_length=effective_declared or 0,
            chain=chain,
            entries=[],
            subdirectories=[],
        )

    first_entry = _read_entry_at(0)
    if first_entry is not None and effective_declared is None:
        effective_declared = first_entry.length

    if effective_declared is None:
        effective_declared = max_chain_entries

    # Clamp safely to prevent runaway traversal on corrupted length values
    slots_to_read = min(effective_declared, max_chain_entries)

    for slot_idx in range(slots_to_read):
        entry = first_entry if slot_idx == 0 else _read_entry_at(slot_idx)
        if entry is None:
            break
        dir_entries.append(entry)
        all_entries.append(entry)

        if entry.exists and not entry.is_dot_entry:
            if entry.is_file:
                f_chain = _trace_chain(fat, sb, entry.cluster, entry.path, "file")
                entry.chain = f_chain
                fat.chains.append(f_chain)
                for st in f_chain.steps:
                    fat.cluster_owners.setdefault(st.relative_cluster, []).append(entry.path)
            elif entry.is_dir:
                if entry.cluster not in visited_dirs and entry.cluster < sb.alloc_end_effective:
                    visited_dirs.add(entry.cluster)
                    sub_node = _traverse_directory(
                        source=source,
                        sb=sb,
                        geom=geom,
                        fat=fat,
                        dir_rel_cluster=entry.cluster,
                        dir_path=entry.path,
                        declared_length=entry.length,
                        visited_dirs=visited_dirs,
                        all_entries=all_entries,
                    )
                    entry.chain = sub_node.chain
                    subdirs.append(sub_node)
                else:
                    # Record chain even if cycle/out-of-range so validator can flag it
                    d_chain = _trace_chain(fat, sb, entry.cluster, entry.path, "directory")
                    entry.chain = d_chain
                    fat.chains.append(d_chain)

    return DirectoryNode(
        path=dir_path,
        relative_cluster=dir_rel_cluster,
        declared_length=effective_declared,
        chain=chain,
        entries=dir_entries,
        subdirectories=subdirs,
    )


def _build_regions(sb: SuperblockData, geom: GeometryInfo, fat: Optional[FatAnalysis]) -> list[RegionInfo]:
    """Build physical/logical region map of the memory card."""
    regions: list[RegionInfo] = []
    ppc = geom.pages_per_cluster
    phys_ps = geom.physical_page_size
    log_ps = geom.logical_page_size
    cs = geom.cluster_size

    def _make_region(name: str, c_start: int, c_end: int, desc: str) -> RegionInfo:
        p_start = c_start * ppc
        p_end = (c_end + 1) * ppc - 1
        return RegionInfo(
            name=name,
            start_cluster=c_start,
            end_cluster=c_end,
            start_page=p_start,
            end_page=p_end,
            physical_start_offset=p_start * phys_ps,
            physical_end_offset=(p_end + 1) * phys_ps,
            logical_start_offset=c_start * cs,
            logical_end_offset=(c_end + 1) * cs,
            description=desc,
        )

    # 1. Superblock (Cluster 0)
    regions.append(_make_region("Superblock (Cluster 0)", 0, 0, "Page 0 superblock and remainder of Cluster 0."))

    # 2. Low Reserved Area (Clusters 1..first IFC - 1)
    active_ifcs = sorted(v for v in sb.ifc_list if 0 < v < geom.clusters_per_card)
    if active_ifcs and active_ifcs[0] > 1:
        regions.append(
            _make_region(
                "Low Reserved Area",
                1,
                active_ifcs[0] - 1,
                "Reserved physical clusters between Superblock and first Indirect FAT Cluster (Erase Block 0).",
            )
        )

    # 3. Indirect FAT Clusters
    if active_ifcs:
        regions.append(
            _make_region(
                "Indirect FAT Clusters (IFC)",
                active_ifcs[0],
                active_ifcs[-1],
                f"{len(active_ifcs)} active IFC cluster(s) referenced by superblock.ifc_list.",
            )
        )

    # 4. Direct FAT Clusters
    if fat and fat.fat_cluster_locations:
        fat_cls = sorted(loc[1] for loc in fat.fat_cluster_locations)
        regions.append(
            _make_region(
                "Direct FAT Clusters",
                fat_cls[0],
                fat_cls[-1],
                f"{len(fat_cls)} Direct FAT cluster(s) mapping allocatable relative clusters.",
            )
        )

    # 5. Allocatable Data Area
    if sb.alloc_end_effective > 0 and sb.alloc_offset < geom.clusters_per_card:
        alloc_last = min(sb.alloc_offset + sb.alloc_end_effective - 1, geom.clusters_per_card - 1)
        regions.append(
            _make_region(
                "Allocatable Data Area",
                sb.alloc_offset,
                alloc_last,
                f"Relative clusters 0..{sb.alloc_end_effective - 1} (Root directory and file/subdirectory data).",
            )
        )

    # 6. Backup Block 2 and Backup Block 1
    if geom.clusters_per_block > 0:
        for label, blk, desc in (
            ("Backup Block 2 (Write Marker)", sb.backup_block2, "Erase block storing atomic write-progress markers."),
            ("Backup Block 1 (Staging Copy)", sb.backup_block1, "Erase block staging target block pages during writes."),
        ):
            if blk < geom.total_blocks_declared:
                c0 = blk * geom.clusters_per_block
                c1 = c0 + geom.clusters_per_block - 1
                regions.append(_make_region(label, c0, c1, desc))

        # 7. Bad Blocks
        for b_idx in sb.bad_block_list:
            if 0 <= b_idx < geom.total_blocks_declared:
                c0 = b_idx * geom.clusters_per_block
                c1 = c0 + geom.clusters_per_block - 1
                regions.append(
                    _make_region(
                        f"Bad Erase Block {b_idx}",
                        c0,
                        c1,
                        "Physical erase block listed in superblock.bad_block_list.",
                    )
                )

    return regions


def analyse_source(
    source_path: str,
    source_type: str = "file",
    manual_format: Optional[str] = None,
    full_tables: bool = False,
) -> AnalysisResult:
    """Perform a complete, strictly read-only MCFS structural analysis."""
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        with ImageSource(source_path, source_type=source_type) as source:
            result = AnalysisResult(
                source_path=source.path,
                source_type=source.source_type,
                analysis_timestamp_utc=timestamp,
                source_size=source.size,
                size_known=source.size_known,
            )

            fmt = detect_format(source, manual_override=manual_format)
            result.format_detection = fmt

            if fmt.detected_format == "unsupported" and manual_format is None:
                result.issues = validate_analysis(result)
                result.status = determine_overall_status(result)
                return result

            # Read Page 0 (logical data + spare)
            page0_data, page0_spare = source.read_logical_page(
                0, fmt.physical_page_size, fmt.logical_page_size
            )
            if len(page0_data) < DEFAULT_PAGE_SIZE:
                result.issues = validate_analysis(result)
                result.status = determine_overall_status(result)
                return result

            # Check for factory-erased / unformatted card (Page 0 all 0xFF or all 0x00)
            if all(b == 0xFF for b in page0_data) or all(b == 0x00 for b in page0_data):
                erase_byte = page0_data[0]
                result.unformatted_card = True
                total_pages_actual = (
                    (source.size // fmt.physical_page_size)
                    if (source.size_known and source.size is not None)
                    else None
                )
                result.geometry = GeometryInfo(
                    physical_page_size=fmt.physical_page_size,
                    logical_page_size=fmt.logical_page_size,
                    spare_size=fmt.spare_size,
                    pages_per_cluster=2,
                    cluster_size=DEFAULT_CLUSTER_SIZE,
                    pages_per_block=16,
                    clusters_per_block=8,
                    clusters_per_card=(total_pages_actual // 2) if total_pages_actual else 0,
                    total_pages_declared=total_pages_actual or 0,
                    total_blocks_declared=(total_pages_actual // 16) if total_pages_actual else 0,
                    actual_image_size=source.size,
                    expected_image_size=None,
                    logical_card_size=(total_pages_actual * DEFAULT_PAGE_SIZE) if total_pages_actual else 0,
                    total_pages_actual=total_pages_actual,
                    erase_byte=erase_byte,
                    computed_max_allocatable_clusters=None,
                )
                if fmt.effective_format == "ecc" and total_pages_actual:
                    result.ecc = scan_image_ecc(source, total_pages_actual, erase_byte=erase_byte)
                else:
                    result.ecc = EccAnalysis(
                        enabled=False,
                        total_pages_scanned=0,
                        erased_pages=0,
                        valid_pages=0,
                        valid_with_erased_spare_tail_pages=0,
                        spare_erased_written_pages=0,
                        single_bit_data_error_pages=0,
                        single_bit_ecc_error_pages=0,
                        uncorrectable_pages=0,
                        truncated_pages=0,
                    )
                result.issues = validate_analysis(result)
                result.status = determine_overall_status(result)
                return result

            # Parse Superblock
            sb = _parse_superblock(page0_data, full_tables=full_tables)
            result.superblock = sb

            # Derive geometry
            logical_page_size = sb.pagesize if sb.pagesize == DEFAULT_PAGE_SIZE else DEFAULT_PAGE_SIZE
            ppc = sb.pages_per_cluster if sb.pages_per_cluster > 0 else 2
            cluster_size = logical_page_size * ppc
            pages_per_block = sb.blocksize if sb.blocksize > 0 else 16
            clusters_per_block = (pages_per_block // ppc) if ppc > 0 else 0
            total_pages_declared = sb.clusters_per_card * ppc
            total_blocks_declared = (
                (total_pages_declared // pages_per_block) if pages_per_block > 0 else 0
            )
            expected_image_size = (
                total_pages_declared * fmt.physical_page_size if total_pages_declared > 0 else None
            )
            total_pages_actual = (
                (source.size // fmt.physical_page_size)
                if (source.size_known and source.size is not None)
                else None
            )
            erase_byte = 0x00 if (sb.cardflags & CF_ERASE_ZEROES) else 0xFF
            max_alloc_ref = _compute_ps2sdk_max_allocatable(
                sb.clusters_per_card, sb.alloc_offset, clusters_per_block, sb.bad_block_list
            )

            geom = GeometryInfo(
                physical_page_size=fmt.physical_page_size,
                logical_page_size=logical_page_size,
                spare_size=fmt.spare_size,
                pages_per_cluster=ppc,
                cluster_size=cluster_size,
                pages_per_block=pages_per_block,
                clusters_per_block=clusters_per_block,
                clusters_per_card=sb.clusters_per_card,
                total_pages_declared=total_pages_declared,
                total_blocks_declared=total_blocks_declared,
                actual_image_size=source.size,
                expected_image_size=expected_image_size,
                logical_card_size=sb.clusters_per_card * cluster_size,
                total_pages_actual=total_pages_actual,
                erase_byte=erase_byte,
                computed_max_allocatable_clusters=max_alloc_ref,
            )
            result.geometry = geom

            # Inspect Page 1 for non-erased bytes (e.g., PCSX2 m_chksum at 0x210 in ECC files)
            page1_data, _ = source.read_logical_page(1, fmt.physical_page_size, logical_page_size)
            if len(page1_data) >= 8 and not all(b == erase_byte for b in page1_data[:8]):
                p1_hex = " ".join(f"{b:02X}" for b in page1_data[:8])
                if fmt.effective_format == "ecc":
                    result.page1_note = (
                        f"Page 1 offset 0x00000210 (physical) contains non-erased bytes [{p1_hex}]. "
                        "PCSX2 FileMemoryCard stores an 8-byte emulator checksum at 0x210; "
                        "purpose on non-PCSX2 images is unverified."
                    )
                else:
                    result.page1_note = (
                        f"Page 1 offset 0x00000200 contains non-erased bytes [{p1_hex}] (unverified purpose)."
                    )

            # Scan ECC across image if ECC layout
            if fmt.effective_format == "ecc":
                pages_to_scan = total_pages_actual if total_pages_actual is not None else total_pages_declared
                if total_pages_declared > 0 and total_pages_actual is not None:
                    pages_to_scan = min(total_pages_declared, total_pages_actual)
                # Guard against absurdly large non-card block devices
                max_sane_pages = 128 * 2048  # 128 MiB max standard PS2 card
                pages_to_scan = min(pages_to_scan, max_sane_pages)
                result.ecc = scan_image_ecc(source, pages_to_scan, erase_byte=erase_byte)
            else:
                result.ecc = EccAnalysis(
                    enabled=False,
                    total_pages_scanned=0,
                    erased_pages=0,
                    valid_pages=0,
                    valid_with_erased_spare_tail_pages=0,
                    spare_erased_written_pages=0,
                    single_bit_data_error_pages=0,
                    single_bit_ecc_error_pages=0,
                    uncorrectable_pages=0,
                    truncated_pages=0,
                )

            # Only proceed with deep MCFS table parsing if superblock magic and core geometry are plausible
            if (
                sb.magic_valid
                and sb.pagesize == DEFAULT_PAGE_SIZE
                and sb.pages_per_cluster > 0
                and sb.clusters_per_card > 0
                and sb.clusters_per_card <= 262144  # up to 256 MiB
            ):
                result.backup_blocks = _analyse_backup_blocks(source, sb, geom)
                fat = _parse_ifc_and_fat(source, sb, geom, full_tables=full_tables)
                result.fat = fat
                result.regions = _build_regions(sb, geom, fat)

                if sb.alloc_end_effective > 0 and sb.rootdir_cluster < sb.alloc_end_effective:
                    visited_dirs: set[int] = {sb.rootdir_cluster}
                    all_entries: list[DirectoryEntryData] = []
                    result.root_directory = _traverse_directory(
                        source=source,
                        sb=sb,
                        geom=geom,
                        fat=fat,
                        dir_rel_cluster=sb.rootdir_cluster,
                        dir_path="/",
                        declared_length=None,
                        visited_dirs=visited_dirs,
                        all_entries=all_entries,
                    )
                    result.all_directory_entries = all_entries

                    # Detect cross-linked clusters and orphaned allocated clusters
                    for rel_cl, owners in fat.cluster_owners.items():
                        if len(owners) > 1:
                            fat.cross_linked_clusters[rel_cl] = owners

                    reachable = set(fat.cluster_owners.keys())
                    for rel_cl, entry in fat.entries.items():
                        if entry.state in ("allocated_link", "allocated_eoc") and rel_cl not in reachable:
                            fat.orphaned_allocated_clusters.append(rel_cl)
                    fat.orphaned_allocated_clusters.sort()
            else:
                result.regions = _build_regions(sb, geom, None)

            result.issues = validate_analysis(result)
            result.status = determine_overall_status(result)
            return result

    except OSError as exc:
        err_result = AnalysisResult(
            source_path=source_path,
            source_type=source_type,
            analysis_timestamp_utc=timestamp,
            source_size=None,
            size_known=False,
            fatal_error=f"Unable to open or read source (read-only): {exc}",
            status="ERROR",
        )
        return err_result
