"""Human-readable text and machine-readable JSON report generators for MCFS Analyser v1.0."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Optional

from . import APP_AUTHOR, APP_AUTHOR_URL, APP_TITLE
from .hex_format import format_offset, format_raw_hex, format_structure_section
from .models import AnalysisResult, DirectoryNode, FatEntryInfo


def _section_header(title: str) -> str:
    bar = "=" * 78
    return f"\n{bar}\n{title}\n{bar}\n"


def _render_directory_tree(node: DirectoryNode, indent: int = 0) -> list[str]:
    lines: list[str] = []
    prefix = "  " * indent
    chain_len = len(node.chain.steps) if node.chain else 0
    lines.append(
        f"{prefix}[DIR] {node.path} (rel_cluster={node.relative_cluster}, "
        f"declared_entries={node.declared_length}, chain_clusters={chain_len})"
    )
    sub_map = {s.path: s for s in node.subdirectories}
    for ent in node.entries:
        if ent.is_dot_entry:
            continue
        c_prefix = "  " * (indent + 1)
        if not ent.exists:
            lines.append(
                f"{c_prefix}[INACTIVE SLOT {ent.entry_index}] '{ent.name}' "
                f"(mode=0x{ent.mode:04X}, length={ent.length}, cluster=0x{ent.cluster:08X})"
            )
        elif ent.is_dir and ent.path in sub_map:
            lines.extend(_render_directory_tree(sub_map[ent.path], indent + 1))
        elif ent.is_dir:
            lines.append(
                f"{c_prefix}[DIR-UNRESOLVED] {ent.path} (cluster={ent.cluster}, length={ent.length})"
            )
        else:
            cl_str = "EMPTY (0xFFFFFFFF)" if ent.cluster == 0xFFFFFFFF else str(ent.cluster)
            ch_len = len(ent.chain.steps) if ent.chain else 0
            closed_note = "" if ent.is_closed else " [NOT CLOSED]"
            hidden_note = " [HIDDEN]" if ent.is_hidden else ""
            lines.append(
                f"{c_prefix}[FILE] {ent.name} (size={ent.length:,} bytes, "
                f"start_rel_cluster={cl_str}, chain_clusters={ch_len}, "
                f"modified={ent.modified.formatted()}){closed_note}{hidden_note}"
            )
    return lines


def _format_fat_entry_record(entry: FatEntryInfo) -> str:
    return "\n".join(
        [
            f"Structure: Direct FAT Cluster {entry.fat_cluster} (Entry {entry.fat_offset})",
            f"Field: FAT[{entry.relative_cluster}] (physical data cluster {entry.physical_cluster})",
            f"Absolute Offset: {format_offset(entry.entry_physical_offset)}",
            f"Logical Offset: {format_offset(entry.entry_logical_offset)}",
            f"Relative Offset: {format_offset(entry.fat_offset * 4)}",
            "Size: 4 bytes",
            "Byte Order: Little-Endian",
            "Verification: Verified",
            f"Raw HEX: {format_raw_hex(entry.raw_bytes)}",
            f"Interpreted Value: 0x{entry.raw_value:08X} ({entry.state}"
            + (f" -> relative cluster {entry.next_cluster}" if entry.next_cluster is not None else "")
            + ")",
            "Description: 32-bit FAT entry mapping a relative allocatable cluster.",
        ]
    )


def render_text_report(result: AnalysisResult, full_tables: bool = False) -> str:
    """Render a complete human-readable English text report for an AnalysisResult."""
    out: list[str] = []

    # 1. Header & Source Information
    out.append("=" * 78)
    out.append(f"{APP_TITLE} - Structural & Logical Analysis Report")
    out.append("=" * 78)
    out.append(f"Author / Credit:      {APP_AUTHOR} ({APP_AUTHOR_URL})")
    out.append(f"Source Path:          {result.source_path}")
    out.append(f"Source Type:          {result.source_type}")
    out.append("Access Mode:          Strictly Read-Only (no writes, repairs, or modifications)")
    out.append(f"Analysis Time (UTC):  {result.analysis_timestamp_utc}")
    if result.size_known and result.source_size is not None:
        out.append(f"Source Size:          {result.source_size:,} bytes ({result.source_size / (1024 * 1024):.4f} MiB)")
    else:
        out.append("Source Size:          Unknown (unbounded or non-seekable device)")
    out.append(f"Overall Status:       {result.status}")

    if result.fatal_error:
        out.append(_section_header("FATAL INPUT ERROR"))
        out.append(result.fatal_error)
        return "\n".join(out) + "\n"

    # 2. Detected Image Format & ECC Handling
    out.append(_section_header("1. DETECTED IMAGE FORMAT & ECC HANDLING"))
    fmt = result.format_detection
    if fmt is not None:
        out.append(f"Extension Hint:       {fmt.extension_hint or 'None'}")
        out.append(f"Detected Format:      {fmt.detected_format}")
        out.append(f"Effective Format:     {fmt.effective_format}")
        out.append(f"Manual Override:      {fmt.manual_override or 'None (auto)'}")
        out.append(f"Detection Confidence: {fmt.confidence}")
        out.append(f"Physical Page Size:   {fmt.physical_page_size} bytes")
        out.append(f"Logical Page Size:    {fmt.logical_page_size} bytes")
        out.append(f"Spare/ECC Per Page:   {fmt.spare_size} bytes")
        if fmt.unsupported_reason:
            out.append(f"Unsupported Reason:   {fmt.unsupported_reason}")
        if fmt.evidence:
            out.append("\nDetection Evidence:")
            for item in fmt.evidence:
                out.append(f"  - {item}")
        if fmt.warnings:
            out.append("\nFormat Warnings:")
            for w in fmt.warnings:
                out.append(f"  [WARNING] {w}")

    # 3. Geometry
    if result.geometry is not None:
        g = result.geometry
        out.append(_section_header("2. DETECTED MEMORY CARD GEOMETRY"))
        out.append(f"Physical Page Size:            {g.physical_page_size} bytes")
        out.append(f"Logical Page Size:             {g.logical_page_size} bytes")
        out.append(f"ECC Spare Bytes per Page:      {g.spare_size} bytes")
        out.append(f"Pages per Cluster:             {g.pages_per_cluster}")
        out.append(f"Cluster Size (Logical):        {g.cluster_size} bytes")
        out.append(f"Pages per Erase Block:         {g.pages_per_block}")
        out.append(f"Clusters per Erase Block:      {g.clusters_per_block}")
        out.append(f"Clusters per Card (Declared):  {g.clusters_per_card:,}")
        out.append(f"Total Pages (Declared):        {g.total_pages_declared:,}")
        out.append(f"Total Erase Blocks (Declared): {g.total_blocks_declared:,}")
        out.append(f"Logical Card Capacity:         {g.logical_card_size:,} bytes ({g.logical_card_size / (1024 * 1024):.2f} MiB)")
        if g.expected_image_size is not None:
            out.append(f"Expected Physical Image Size:  {g.expected_image_size:,} bytes")
        if g.actual_image_size is not None:
            out.append(f"Actual Physical Image Size:    {g.actual_image_size:,} bytes")
        if g.total_pages_actual is not None:
            out.append(f"Actual Complete Pages in Src:  {g.total_pages_actual:,}")
        out.append(f"Erased Flash Polarity Byte:    0x{g.erase_byte:02X}")
        if g.computed_max_allocatable_clusters is not None:
            out.append(f"ps2sdk Max Allocatable Cap:    {g.computed_max_allocatable_clusters:,} clusters")
        out.append(
            f"Offset Translation Formula:    physical_offset = (logical_offset // {g.logical_page_size}) * "
            f"{g.physical_page_size} + (logical_offset % {g.logical_page_size})"
        )
        if result.page1_note:
            out.append(f"Page 1 Note:                   {result.page1_note}")

    # 4. Filesystem Structure Overview & Reserved Areas
    if result.regions or (result.fat and result.fat.space):
        out.append(_section_header("3. FILESYSTEM STRUCTURE OVERVIEW & RESERVED AREAS"))
        if result.regions:
            out.append("Memory Card Regions (Physical vs. Logical Offsets):")
            for reg in result.regions:
                out.append(
                    f"  - {reg.name}\n"
                    f"      Clusters: {reg.start_cluster}..{reg.end_cluster} "
                    f"| Pages: {reg.start_page}..{reg.end_page}\n"
                    f"      Physical Bytes: {format_offset(reg.physical_start_offset)} .. {format_offset(reg.physical_end_offset)}\n"
                    f"      Logical Bytes:  {format_offset(reg.logical_start_offset)} .. {format_offset(reg.logical_end_offset)}\n"
                    f"      Description:    {reg.description}"
                )

        if result.fat and result.fat.space:
            sp = result.fat.space
            out.append("\nAllocatable Space Accounting:")
            out.append(f"  Total Allocatable:  {sp.total_allocatable_clusters:,} clusters ({sp.total_allocatable_bytes:,} bytes)")
            out.append(
                f"  Occupied/Allocated: {sp.allocated_clusters:,} clusters ({sp.allocated_bytes:,} bytes, {sp.utilization_percent:.2f}%)"
            )
            out.append(f"  Free (Clean 0x7FFFFFFF): {sp.free_clean_clusters:,} clusters")
            out.append(f"  Free (Stale Deleted):    {sp.free_stale_clusters:,} clusters")
            out.append(f"  Total Free Space:   {sp.total_free_clusters:,} clusters ({sp.total_free_bytes:,} bytes)")
            out.append(f"  Bad Clusters:       {sp.bad_clusters:,} clusters ({sp.bad_bytes:,} bytes)")
            out.append(f"  Invalid FAT Refs:   {sp.invalid_fat_entries:,}")
            if sp.unmapped_clusters > 0:
                out.append(f"  Unmapped Clusters:  {sp.unmapped_clusters:,}")

    # 5. ECC / Spare Area Analysis
    if result.ecc is not None:
        out.append(_section_header("4. ECC / SPARE AREA ANALYSIS"))
        ecc = result.ecc
        if not ecc.enabled:
            out.append("Image layout is non-ECC (512 bytes/page). No spare/ECC bytes are present.")
        else:
            out.append(f"Pages Scanned:                         {ecc.total_pages_scanned:,}")
            out.append(f"Erased Pages (Skipped):                {ecc.erased_pages:,}")
            out.append(f"Valid Written Pages:                   {ecc.valid_pages:,}")
            if ecc.valid_with_erased_spare_tail_pages > 0:
                out.append(
                    f"  (Valid ECC with 0xFF spare[15] tail: {ecc.valid_with_erased_spare_tail_pages:,} "
                    "-- typical of PCSX2 ConvertNoECCtoRAW images)"
                )
            out.append(f"Written Pages with Erased Spare:       {ecc.spare_erased_written_pages:,}")
            out.append(f"Single-Bit Data Error Pages:           {ecc.single_bit_data_error_pages:,}")
            out.append(f"Single-Bit ECC Parity Error Pages:     {ecc.single_bit_ecc_error_pages:,}")
            out.append(f"Uncorrectable ECC Error Pages:         {ecc.uncorrectable_pages:,}")
            out.append(f"Truncated Pages:                       {ecc.truncated_pages:,}")
            if ecc.error_samples:
                out.append(
                    f"\nECC Anomaly Samples (showing {len(ecc.error_samples)} of {ecc.total_error_records} record(s)):"
                )
                for err in ecc.error_samples:
                    slice_str = f"slice {err.slice_index}" if err.slice_index is not None else "page"
                    out.append(
                        f"  - Page {err.page_index} ({slice_str}) at {format_offset(err.physical_offset)}: "
                        f"{err.status} | stored=[{format_raw_hex(err.stored_ecc)}] "
                        f"computed=[{format_raw_hex(err.computed_ecc)}] | {err.note}"
                    )

    # 6. Backup Blocks Analysis
    if result.backup_blocks is not None:
        bk = result.backup_blocks
        out.append(_section_header("5. BACKUP BLOCKS ANALYSIS"))
        out.append(f"Backup Block 1 (Staging):       Erase Block {bk.backup_block1}")
        out.append(f"Backup Block 2 (Write Marker):  Erase Block {bk.backup_block2}")
        out.append(f"Observed State:                 {bk.state}")
        if bk.target_block is not None:
            out.append(f"Recorded Target Erase Block:    {bk.target_block}")
        out.append(
            f"Backup Block 1 Populated Pages: {bk.backup_block1_non_erased_pages}/{bk.backup_block1_total_pages}"
        )

    # 7. Detailed Structure Analysis (Field-by-Field Hexadecimal Representation)
    out.append(_section_header("6. DETAILED STRUCTURE ANALYSIS (FIELD-BY-FIELD HEX)"))

    if result.superblock is not None:
        out.append(format_structure_section(result.superblock.structure))
        out.append("")

    if result.ecc and result.ecc.page0_spare_structure is not None:
        out.append(format_structure_section(result.ecc.page0_spare_structure))
        out.append("")

    if result.backup_blocks and result.backup_blocks.structure is not None:
        out.append(format_structure_section(result.backup_blocks.structure))
        out.append("")

    if result.fat is not None:
        for ifc in result.fat.ifc_clusters:
            out.append(format_structure_section(ifc.structure))
            out.append("")

        out.append("--- Direct FAT Clusters & Cluster Chains ---")
        out.append(f"Active Direct FAT Clusters: {len(result.fat.fat_cluster_locations)}")
        for ind_idx, phys_cl, phys_off, log_off in result.fat.fat_cluster_locations:
            out.append(
                f"  Indirect[{ind_idx}] -> Physical Cluster {phys_cl} "
                f"(Physical {format_offset(phys_off)}, Logical {format_offset(log_off)})"
            )

        if result.fat.chains:
            out.append(f"\nTraced Cluster Chains ({len(result.fat.chains)}):")
            for ch in result.fat.chains:
                if ch.termination_status == "empty_file":
                    out.append(f"  - [{ch.owner_type.upper()}] {ch.owner_path}: EMPTY (start=0xFFFFFFFF)")
                else:
                    rel_list = [str(s.relative_cluster) for s in ch.steps]
                    if len(rel_list) > 24 and not full_tables:
                        chain_str = " -> ".join(rel_list[:12]) + f" -> ... ({len(rel_list)} total) ... -> " + " -> ".join(rel_list[-4:])
                    else:
                        chain_str = " -> ".join(rel_list)
                    out.append(
                        f"  - [{ch.owner_type.upper()}] {ch.owner_path} "
                        f"({len(ch.steps)} cluster(s), status={ch.termination_status}): {chain_str}"
                    )

        # Field-by-field FAT entries (all non-free-clean by default, or every slot if full_tables)
        selected_fat = [
            result.fat.entries[k]
            for k in sorted(result.fat.entries.keys())
            if full_tables or result.fat.entries[k].state != "free_clean"
        ]
        out.append(
            f"\nFAT Entries Detailed Hex ({len(selected_fat)} shown; "
            + ("full table enabled" if full_tables else "allocated, stale-free, bad, and invalid entries shown; pass --full-tables for all free slots")
            + "):"
        )
        for fe in selected_fat:
            out.append("")
            out.append(_format_fat_entry_record(fe))
        out.append("")

    # Directory Tree & Entries
    if result.root_directory is not None:
        out.append(_section_header("7. DIRECTORY TREE & METADATA (McFsEntry)"))
        out.append("Logical Directory Hierarchy:")
        out.extend(_render_directory_tree(result.root_directory))
        out.append("")
        out.append(f"Detailed Directory Entry Structures ({len(result.all_directory_entries)} analysed):")
        for ent in result.all_directory_entries:
            if ent.structure is not None:
                out.append("")
                out.append(format_structure_section(ent.structure))

    # 8. Validation Results & Detected Inconsistencies
    out.append(_section_header("8. VALIDATION RESULTS & DETECTED INCONSISTENCIES"))
    errors = [i for i in result.issues if i.severity == "ERROR"]
    warnings = [i for i in result.issues if i.severity == "WARNING"]
    infos = [i for i in result.issues if i.severity == "INFO"]

    if not result.issues:
        out.append("No structural or logical inconsistencies detected.")
    else:
        for label, group in (("ERRORS", errors), ("WARNINGS", warnings), ("INFORMATIONAL NOTES", infos)):
            if not group:
                continue
            out.append(f"{label} ({len(group)}):")
            for iss in group:
                loc_parts: list[str] = []
                if iss.structure:
                    loc_parts.append(iss.structure)
                if iss.offset is not None:
                    loc_parts.append(f"offset {format_offset(iss.offset)}")
                loc_str = f" [{', '.join(loc_parts)}]" if loc_parts else ""
                out.append(f"  [{iss.severity}] ({iss.code} / {iss.category}){loc_str}: {iss.message}")
            out.append("")

    # 9. Verification Legend & Reference Notes
    out.append(_section_header("9. VERIFICATION LEGEND & REFERENCE NOTES"))
    out.append("Verification Labels Used in This Report:")
    out.append("  - Verified: Structure/field layout and semantics verified directly in ps2sdk, sd2psXtd/firmware, PCSX2, and Memory-Card-Annihilator.")
    out.append("  - Verified (Runtime/Extended Tail): Field present in MCDevInfo / MCA fmtMCHeader (bytes 0x150..0x17F) and written by formatters, but recomputed on mount by ps2sdk/sd2psXtd.")
    out.append("  - Unverified / Unknown: Reserved, padding, or bitfield whose exact purpose is not confirmed in the reference implementations.")
    out.append("Scope Note:")
    out.append("  - MCFS Analyser is strictly a read-only structural analyser, not a file recovery tool.")
    out.append("  - Inactive directory slots and stale free FAT links are reported strictly to document on-disk structural state.")

    # 10. Analysis Summary
    out.append(_section_header("10. ANALYSIS SUMMARY"))
    out.append(f"Overall Status:           {result.status}")
    out.append(f"Validation Errors:        {len(errors)}")
    out.append(f"Validation Warnings:      {len(warnings)}")
    out.append(f"Informational Notes:      {len(infos)}")
    out.append(f"Directory Entries Parsed: {len(result.all_directory_entries)}")
    if result.fat:
        out.append(f"Cluster Chains Traced:    {len(result.fat.chains)}")
        out.append(f"Cross-Linked Clusters:    {len(result.fat.cross_linked_clusters)}")
        out.append(f"Orphaned Clusters:        {len(result.fat.orphaned_allocated_clusters)}")

    return "\n".join(out) + "\n"


def render_json_report(result: AnalysisResult, full_tables: bool = False) -> str:
    """Render a machine-readable JSON report for an AnalysisResult."""
    return json.dumps(result.to_dict(full_tables=full_tables), indent=2, ensure_ascii=False) + "\n"


def _sanitize_name(source_path: str) -> str:
    name = os.path.basename(source_path.rstrip("\\/"))
    if not name:
        name = source_path
    sanitized = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_")
    return sanitized or "mcfs_source"


def resolve_report_paths(
    report_arg: str,
    source_paths: list[str],
    report_format: str,
) -> list[tuple[Optional[Path], Optional[Path]]]:
    """Resolve separate (text_path, json_path) output paths for every analysed source.

    Guarantees a distinct report file per analysed image or block device.
    """
    want_text = report_format in ("text", "both")
    want_json = report_format in ("json", "both")

    is_dir_target = (
        os.path.isdir(report_arg)
        or report_arg.endswith("/")
        or report_arg.endswith("\\")
    )
    multi = len(source_paths) > 1 or is_dir_target

    results: list[tuple[Optional[Path], Optional[Path]]] = []
    used_stems: dict[str, int] = {}

    if not multi:
        base = Path(report_arg)
        if report_format == "text":
            results.append((base, None))
        elif report_format == "json":
            results.append((None, base))
        else:
            text_p = base if base.suffix.lower() != ".json" else base.with_suffix(".txt")
            json_p = base.with_suffix(".json") if text_p.suffix else Path(f"{base}.json")
            results.append((text_p, json_p))
        return results

    for src in source_paths:
        safe = _sanitize_name(src)
        count = used_stems.get(safe, 0) + 1
        used_stems[safe] = count
        unique_label = safe if count == 1 else f"{safe}_{count}"

        if is_dir_target:
            out_dir = Path(report_arg)
            text_p = out_dir / f"{unique_label}_report.txt" if want_text else None
            json_p = out_dir / f"{unique_label}_report.json" if want_json else None
        else:
            base = Path(report_arg)
            parent = base.parent
            stem = base.stem
            suffix = base.suffix or ".txt"
            if want_text and want_json:
                text_suffix = ".txt" if suffix.lower() == ".json" else suffix
                text_p = parent / f"{stem}_{unique_label}{text_suffix}"
                json_p = parent / f"{stem}_{unique_label}.json"
            elif want_text:
                text_p = parent / f"{stem}_{unique_label}{suffix}"
                json_p = None
            else:
                json_suffix = ".json" if suffix.lower() != ".json" else suffix
                text_p = None
                json_p = parent / f"{stem}_{unique_label}{json_suffix}"

        results.append((text_p, json_p))

    return results
