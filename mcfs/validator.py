"""Strictly read-only structural and logical validator for MCFS images.

Never repairs, modifies, or writes to the analysed source. Produces categorized
ValidationIssue records (ERROR, WARNING, INFO) for every detected anomaly.
"""

from __future__ import annotations

import math

from .constants import (
    ACTIVE_BAD_BLOCK_SCAN_LIMIT,
    CF_USE_ECC,
    DEFAULT_CLUSTER_SIZE,
    DEFAULT_PAGE_SIZE,
    DIR_ENTRY_SIZE,
    EMPTY_FILE_CLUSTER,
)
from .models import AnalysisResult, DirectoryNode, ValidationIssue


def _validate_directory_node(
    node: DirectoryNode,
    parent_cluster: int,
    parent_entry_index: int,
    is_root: bool,
    result: AnalysisResult,
    issues: list[ValidationIssue],
) -> None:
    sb = result.superblock
    geom = result.geometry
    assert sb is not None and geom is not None

    entries_per_cluster = geom.cluster_size // DIR_ENTRY_SIZE if geom.cluster_size >= DIR_ENTRY_SIZE else 2
    chain_len = len(node.chain.steps) if node.chain else 0
    chain_capacity = chain_len * entries_per_cluster

    if node.chain and node.chain.termination_status != "eoc":
        issues.append(
            ValidationIssue(
                severity="ERROR",
                code="DIR_CHAIN_INVALID",
                category="Cluster Chains",
                message=(
                    f"Directory '{node.path}' FAT chain starting at relative cluster {node.relative_cluster} "
                    f"terminated abnormally with status '{node.chain.termination_status}'"
                    + (f" (cycle to cluster {node.chain.cycle_target})" if node.chain.cycle_target is not None else "")
                    + "."
                ),
                structure=f"Directory: {node.path}",
            )
        )

    if node.declared_length > chain_capacity:
        issues.append(
            ValidationIssue(
                severity="ERROR",
                code="DIR_LENGTH_EXCEEDS_CHAIN",
                category="Directory Consistency",
                message=(
                    f"Directory '{node.path}' declares length={node.declared_length} entries, "
                    f"but its FAT chain holds only {chain_capacity} entry slots ({chain_len} cluster(s))."
                ),
                structure=f"Directory: {node.path}",
            )
        )

    # Check '.' and '..' invariants (verified in ps2sdk mcman_setdevinfos and sd2psXtd)
    if len(node.entries) < 2:
        issues.append(
            ValidationIssue(
                severity="ERROR",
                code="DIR_MISSING_DOT_ENTRIES",
                category="Directory Consistency",
                message=f"Directory '{node.path}' has fewer than 2 entries (missing '.' and/or '..').",
                structure=f"Directory: {node.path}",
            )
        )
    else:
        dot = node.entries[0]
        dotdot = node.entries[1]
        if dot.name != ".":
            issues.append(
                ValidationIssue(
                    severity="ERROR",
                    code="DIR_INVALID_DOT_NAME",
                    category="Directory Consistency",
                    message=f"Directory '{node.path}' entry 0 is named '{dot.name}' instead of '.'.",
                    structure=f"Directory Entry: {dot.path}",
                    offset=dot.physical_offset,
                )
            )
        if dotdot.name != "..":
            issues.append(
                ValidationIssue(
                    severity="ERROR",
                    code="DIR_INVALID_DOTDOT_NAME",
                    category="Directory Consistency",
                    message=f"Directory '{node.path}' entry 1 is named '{dotdot.name}' instead of '..'.",
                    structure=f"Directory Entry: {dotdot.path}",
                    offset=dotdot.physical_offset,
                )
            )
        if not is_root and dot.name == ".":
            if dot.cluster != parent_cluster or dot.dir_entry != parent_entry_index:
                issues.append(
                    ValidationIssue(
                        severity="WARNING",
                        code="DIR_DOT_BACKREF_MISMATCH",
                        category="Directory Consistency",
                        message=(
                            f"Subdirectory '{node.path}' '.' back-reference is (cluster={dot.cluster}, "
                            f"dir_entry={dot.dir_entry}), expected parent (cluster={parent_cluster}, "
                            f"dir_entry={parent_entry_index})."
                        ),
                        structure=f"Directory Entry: {dot.path}",
                        offset=dot.physical_offset,
                    )
                )

    for entry in node.entries:
        if entry.exists:
            if entry.is_file and entry.is_dir:
                issues.append(
                    ValidationIssue(
                        severity="ERROR",
                        code="ENTRY_CONFLICTING_TYPE_FLAGS",
                        category="Directory Entry",
                        message=f"Entry '{entry.path}' has both FILE (0x0010) and SUBDIR (0x0020) flags set.",
                        structure=f"Directory Entry: {entry.path}",
                        offset=entry.physical_offset,
                    )
                )
            elif not entry.is_file and not entry.is_dir:
                issues.append(
                    ValidationIssue(
                        severity="ERROR",
                        code="ENTRY_MISSING_TYPE_FLAG",
                        category="Directory Entry",
                        message=f"Active entry '{entry.path}' has neither FILE (0x0010) nor SUBDIR (0x0020) flag set.",
                        structure=f"Directory Entry: {entry.path}",
                        offset=entry.physical_offset,
                    )
                )

            if not entry.created.is_valid_calendar():
                issues.append(
                    ValidationIssue(
                        severity="WARNING",
                        code="ENTRY_INVALID_CREATED_TIME",
                        category="Directory Entry",
                        message=f"Entry '{entry.path}' has invalid creation timestamp: {entry.created.formatted()}.",
                        structure=f"Directory Entry: {entry.path}",
                        offset=entry.physical_offset + 0x08,
                    )
                )
            if not entry.modified.is_valid_calendar():
                issues.append(
                    ValidationIssue(
                        severity="WARNING",
                        code="ENTRY_INVALID_MODIFIED_TIME",
                        category="Directory Entry",
                        message=f"Entry '{entry.path}' has invalid modification timestamp: {entry.modified.formatted()}.",
                        structure=f"Directory Entry: {entry.path}",
                        offset=entry.physical_offset + 0x18,
                    )
                )

            if entry.is_file and not entry.is_dot_entry:
                if not entry.is_closed:
                    issues.append(
                        ValidationIssue(
                            severity="WARNING",
                            code="FILE_NOT_CLOSED",
                            category="File Metadata",
                            message=(
                                f"File '{entry.path}' does not have the CLOSED flag (0x0080) set; "
                                "write may have been interrupted or file created by an older browser."
                            ),
                            structure=f"Directory Entry: {entry.path}",
                            offset=entry.physical_offset,
                        )
                    )
                if entry.length > 0 and entry.cluster == EMPTY_FILE_CLUSTER:
                    issues.append(
                        ValidationIssue(
                            severity="ERROR",
                            code="FILE_NONEMPTY_NO_CLUSTER",
                            category="Cluster Chains",
                            message=f"File '{entry.path}' has length={entry.length} bytes but cluster=0xFFFFFFFF.",
                            structure=f"Directory Entry: {entry.path}",
                            offset=entry.physical_offset + 0x10,
                        )
                    )
                elif entry.length == 0 and entry.cluster != EMPTY_FILE_CLUSTER:
                    issues.append(
                        ValidationIssue(
                            severity="WARNING",
                            code="FILE_EMPTY_WITH_CLUSTER",
                            category="Cluster Chains",
                            message=(
                                f"File '{entry.path}' has length=0 bytes but starting cluster={entry.cluster} "
                                "(expected 0xFFFFFFFF for an empty file)."
                            ),
                            structure=f"Directory Entry: {entry.path}",
                            offset=entry.physical_offset + 0x10,
                        )
                    )

                if entry.chain is not None:
                    if entry.chain.termination_status not in ("eoc", "empty_file"):
                        issues.append(
                            ValidationIssue(
                                severity="ERROR",
                                code="FILE_CHAIN_INVALID",
                                category="Cluster Chains",
                                message=(
                                    f"File '{entry.path}' FAT chain starting at relative cluster {entry.cluster} "
                                    f"terminated abnormally with status '{entry.chain.termination_status}'"
                                    + (
                                        f" (cycle to cluster {entry.chain.cycle_target})"
                                        if entry.chain.cycle_target is not None
                                        else ""
                                    )
                                    + "."
                                ),
                                structure=f"Directory Entry: {entry.path}",
                                offset=entry.physical_offset,
                            )
                        )
                    allocated_bytes = len(entry.chain.steps) * geom.cluster_size
                    if entry.length > allocated_bytes:
                        issues.append(
                            ValidationIssue(
                                severity="ERROR",
                                code="FILE_LENGTH_EXCEEDS_CHAIN",
                                category="Cluster Chains",
                                message=(
                                    f"File '{entry.path}' declares length={entry.length:,} bytes, "
                                    f"exceeding allocated chain capacity of {allocated_bytes:,} bytes "
                                    f"({len(entry.chain.steps)} cluster(s))."
                                ),
                                structure=f"Directory Entry: {entry.path}",
                                offset=entry.physical_offset,
                            )
                        )
                    elif entry.length > 0:
                        needed_clusters = math.ceil(entry.length / geom.cluster_size)
                        if len(entry.chain.steps) > needed_clusters:
                            issues.append(
                                ValidationIssue(
                                    severity="WARNING",
                                    code="FILE_CHAIN_EXCESS_CLUSTERS",
                                    category="Cluster Chains",
                                    message=(
                                        f"File '{entry.path}' has {len(entry.chain.steps)} allocated cluster(s) "
                                        f"for {entry.length:,} bytes (only {needed_clusters} needed)."
                                    ),
                                    structure=f"Directory Entry: {entry.path}",
                                    offset=entry.physical_offset,
                                )
                            )

    # Recurse into child directory nodes
    subdir_by_path = {sub.path: sub for sub in node.subdirectories}
    for entry in node.entries:
        if entry.exists and entry.is_dir and not entry.is_dot_entry:
            sub_node = subdir_by_path.get(entry.path)
            if sub_node is not None:
                _validate_directory_node(
                    node=sub_node,
                    parent_cluster=node.relative_cluster,
                    parent_entry_index=entry.entry_index,
                    is_root=False,
                    result=result,
                    issues=issues,
                )


def validate_analysis(result: AnalysisResult) -> list[ValidationIssue]:
    """Run all read-only structural and logical checks on an AnalysisResult."""
    issues: list[ValidationIssue] = []

    if result.fatal_error:
        issues.append(
            ValidationIssue(
                severity="ERROR",
                code="SOURCE_READ_ERROR",
                category="Input Source",
                message=result.fatal_error,
            )
        )
        return issues

    fmt = result.format_detection
    if fmt is not None:
        if fmt.detected_format == "unsupported":
            issues.append(
                ValidationIssue(
                    severity="ERROR",
                    code="UNSUPPORTED_FORMAT",
                    category="Format Detection",
                    message=fmt.unsupported_reason or "Unsupported memory card image format.",
                )
            )
            return issues

        if fmt.detected_format == "ambiguous":
            issues.append(
                ValidationIssue(
                    severity="WARNING",
                    code="AMBIGUOUS_FORMAT",
                    category="Format Detection",
                    message=(
                        "ECC vs. non-ECC layout could not be determined unambiguously. "
                        "Re-run with --format ecc or --format non-ecc to specify explicitly."
                    ),
                )
            )

        for warn in fmt.warnings:
            issues.append(
                ValidationIssue(
                    severity="WARNING",
                    code="FORMAT_DETECTION_WARNING",
                    category="Format Detection",
                    message=warn,
                )
            )

        if result.size_known and result.source_size is not None:
            if result.source_size < DEFAULT_PAGE_SIZE:
                issues.append(
                    ValidationIssue(
                        severity="ERROR",
                        code="IMAGE_TRUNCATED_HEADER",
                        category="Image Size",
                        message=(
                            f"Image is truncated ({result.source_size} bytes); "
                            f"at least {DEFAULT_PAGE_SIZE} bytes are required for Page 0 superblock."
                        ),
                    )
                )
                return issues
            if result.source_size % fmt.physical_page_size != 0:
                issues.append(
                    ValidationIssue(
                        severity="ERROR",
                        code="IMAGE_SIZE_NOT_PAGE_ALIGNED",
                        category="Image Size",
                        message=(
                            f"Image size ({result.source_size:,} bytes) is not evenly divisible by "
                            f"physical page size ({fmt.physical_page_size} bytes); "
                            f"remainder is {result.source_size % fmt.physical_page_size} bytes."
                        ),
                    )
                )

    if result.unformatted_card:
        erase_val = result.geometry.erase_byte if result.geometry else 0xFF
        issues.append(
            ValidationIssue(
                severity="INFO",
                code="UNFORMATTED_CARD",
                category="Superblock",
                message=(
                    f"Page 0 is uniformly filled with 0x{erase_val:02X}. "
                    "The memory card appears unformatted / factory-erased (no MCFS superblock present)."
                ),
                structure="Superblock (Page 0)",
                offset=0,
            )
        )
        return issues

    sb = result.superblock
    geom = result.geometry
    if sb is None or geom is None:
        return issues

    # Superblock checks
    if not sb.magic_valid:
        issues.append(
            ValidationIssue(
                severity="ERROR",
                code="INVALID_SUPERBLOCK_MAGIC",
                category="Superblock",
                message="Page 0 does not start with the required 28-byte signature 'Sony PS2 Memory Card Format '.",
                structure="Superblock (Page 0)",
                offset=0,
            )
        )

    if sb.version_major == 1 and sb.version_minor == 0:
        issues.append(
            ValidationIssue(
                severity="ERROR",
                code="UNSUPPORTED_MCFS_VERSION_1_0",
                category="Superblock",
                message="Superblock declares version 1.0, which is rejected by ps2sdk and sd2psXtd.",
                structure="Superblock (Page 0)",
                offset=0x1C,
            )
        )
    elif sb.v11_alloc_end_adjusted:
        issues.append(
            ValidationIssue(
                severity="INFO",
                code="MCFS_VERSION_1_1_ALLOC_END",
                category="Superblock",
                message=(
                    f"MCFS v1.1 alloc_end adjustment applied for analysis: raw={sb.alloc_end_raw}, "
                    f"effective={sb.alloc_end_effective} (per ps2sdk mcman_setdevinfos)."
                ),
                structure="Superblock (Page 0)",
                offset=0x38,
            )
        )

    if sb.pagesize != DEFAULT_PAGE_SIZE:
        issues.append(
            ValidationIssue(
                severity="ERROR",
                code="INVALID_PAGE_SIZE",
                category="Superblock Geometry",
                message=f"Superblock pagesize is {sb.pagesize} bytes (expected 512 bytes).",
                structure="Superblock (Page 0)",
                offset=0x28,
            )
        )

    if sb.pages_per_cluster == 0 or (sb.pagesize > 0 and sb.pagesize * sb.pages_per_cluster != DEFAULT_CLUSTER_SIZE):
        issues.append(
            ValidationIssue(
                severity="ERROR",
                code="INVALID_CLUSTER_GEOMETRY",
                category="Superblock Geometry",
                message=(
                    f"Invalid pages_per_cluster={sb.pages_per_cluster} with pagesize={sb.pagesize} "
                    f"(expected cluster size {DEFAULT_CLUSTER_SIZE} bytes)."
                ),
                structure="Superblock (Page 0)",
                offset=0x2A,
            )
        )

    if sb.blocksize == 0 or (sb.pages_per_cluster > 0 and sb.blocksize % sb.pages_per_cluster != 0):
        issues.append(
            ValidationIssue(
                severity="ERROR",
                code="INVALID_BLOCK_SIZE",
                category="Superblock Geometry",
                message=f"Invalid blocksize={sb.blocksize} pages per erase block.",
                structure="Superblock (Page 0)",
                offset=0x2C,
            )
        )

    if sb.clusters_per_card == 0:
        issues.append(
            ValidationIssue(
                severity="ERROR",
                code="ZERO_CLUSTERS_PER_CARD",
                category="Superblock Geometry",
                message="Superblock clusters_per_card is 0.",
                structure="Superblock (Page 0)",
                offset=0x30,
            )
        )

    if geom.expected_image_size is not None and geom.actual_image_size is not None:
        if geom.actual_image_size < geom.expected_image_size:
            issues.append(
                ValidationIssue(
                    severity="ERROR",
                    code="IMAGE_TRUNCATED",
                    category="Image Size",
                    message=(
                        f"Image is truncated: actual size is {geom.actual_image_size:,} bytes, "
                        f"but superblock geometry requires {geom.expected_image_size:,} bytes."
                    ),
                )
            )
        elif geom.actual_image_size > geom.expected_image_size:
            issues.append(
                ValidationIssue(
                    severity="WARNING",
                    code="IMAGE_TRAILING_DATA",
                    category="Image Size",
                    message=(
                        f"Source size ({geom.actual_image_size:,} bytes) exceeds declared MCFS geometry "
                        f"({geom.expected_image_size:,} bytes) by {geom.actual_image_size - geom.expected_image_size:,} bytes."
                    ),
                )
            )

    if sb.magic_valid and sb.rootdir_cluster != 0:
        issues.append(
            ValidationIssue(
                severity="ERROR",
                code="NONZERO_ROOTDIR_CLUSTER",
                category="Superblock",
                message=f"Superblock rootdir_cluster is {sb.rootdir_cluster} (must be 0 in ps2sdk and sd2psXtd).",
                structure="Superblock (Page 0)",
                offset=0x3C,
            )
        )

    if sb.magic_valid and sb.clusters_per_card > 0:
        if sb.alloc_offset >= sb.clusters_per_card:
            issues.append(
                ValidationIssue(
                    severity="ERROR",
                    code="ALLOC_OFFSET_OUT_OF_RANGE",
                    category="Superblock",
                    message=(
                        f"alloc_offset ({sb.alloc_offset}) is out of range for "
                        f"clusters_per_card ({sb.clusters_per_card})."
                    ),
                    structure="Superblock (Page 0)",
                    offset=0x34,
                )
            )
        elif sb.alloc_offset + sb.alloc_end_effective > sb.clusters_per_card:
            issues.append(
                ValidationIssue(
                    severity="ERROR",
                    code="ALLOC_END_OUT_OF_RANGE",
                    category="Superblock",
                    message=(
                        f"alloc_offset + alloc_end ({sb.alloc_offset} + {sb.alloc_end_effective} = "
                        f"{sb.alloc_offset + sb.alloc_end_effective}) exceeds clusters_per_card ({sb.clusters_per_card})."
                    ),
                    structure="Superblock (Page 0)",
                    offset=0x38,
                )
            )

        if geom.total_blocks_declared > 0:
            if sb.backup_block1 >= geom.total_blocks_declared:
                issues.append(
                    ValidationIssue(
                        severity="ERROR",
                        code="BACKUP_BLOCK1_OUT_OF_RANGE",
                        category="Backup Blocks",
                        message=f"backup_block1 ({sb.backup_block1}) >= total erase blocks ({geom.total_blocks_declared}).",
                        structure="Superblock (Page 0)",
                        offset=0x40,
                    )
                )
            if sb.backup_block2 >= geom.total_blocks_declared:
                issues.append(
                    ValidationIssue(
                        severity="ERROR",
                        code="BACKUP_BLOCK2_OUT_OF_RANGE",
                        category="Backup Blocks",
                        message=f"backup_block2 ({sb.backup_block2}) >= total erase blocks ({geom.total_blocks_declared}).",
                        structure="Superblock (Page 0)",
                        offset=0x44,
                    )
                )
            if sb.backup_block1 == sb.backup_block2:
                issues.append(
                    ValidationIssue(
                        severity="ERROR",
                        code="BACKUP_BLOCKS_IDENTICAL",
                        category="Backup Blocks",
                        message=f"backup_block1 and backup_block2 both point to block {sb.backup_block1}.",
                        structure="Superblock (Page 0)",
                        offset=0x40,
                    )
                )

        # Bad block list checks
        for idx, blk in enumerate(sb.bad_block_list):
            if blk == -1:
                continue
            if blk < 0 or (geom.total_blocks_declared > 0 and blk >= geom.total_blocks_declared):
                issues.append(
                    ValidationIssue(
                        severity="ERROR",
                        code="BAD_BLOCK_OUT_OF_RANGE",
                        category="Bad Blocks",
                        message=f"bad_block_list[{idx}] = {blk} is outside erase block range 0..{geom.total_blocks_declared - 1}.",
                        structure="Superblock (Page 0)",
                        offset=0xD0 + idx * 4,
                    )
                )
            elif idx >= ACTIVE_BAD_BLOCK_SCAN_LIMIT:
                issues.append(
                    ValidationIssue(
                        severity="WARNING",
                        code="BAD_BLOCK_BEYOND_ACTIVE_LIMIT",
                        category="Bad Blocks",
                        message=(
                            f"bad_block_list[{idx}] = {blk} is at index >= {ACTIVE_BAD_BLOCK_SCAN_LIMIT}; "
                            "ps2sdk and sd2psXtd active bad-block loops scan only indices 0..15."
                        ),
                        structure="Superblock (Page 0)",
                        offset=0xD0 + idx * 4,
                    )
                )

        # Extended tail informational checks
        if sb.cardtype not in (0, 2, 0xFF):
            issues.append(
                ValidationIssue(
                    severity="WARNING",
                    code="EXTENDED_CARDTYPE_UNEXPECTED",
                    category="Superblock Extended Tail",
                    message=f"Extended tail cardtype at 0x150 is {sb.cardtype} (expected 2 for PS2; recomputed on mount).",
                    structure="Superblock (Page 0)",
                    offset=0x150,
                )
            )
        if fmt is not None and sb.cardflags not in (0, 0xFF):
            flag_ecc = bool(sb.cardflags & CF_USE_ECC)
            if fmt.effective_format == "ecc" and not flag_ecc:
                issues.append(
                    ValidationIssue(
                        severity="INFO",
                        code="CARDFLAGS_ECC_BIT_CLEAR",
                        category="Superblock Extended Tail",
                        message=(
                            f"Image uses ECC layout (528 B/page), while extended tail cardflags (0x{sb.cardflags:02X}) "
                            "does not set CF_USE_ECC (0x01). Note: cardflags is runtime-derived on mount."
                        ),
                        structure="Superblock (Page 0)",
                        offset=0x151,
                    )
                )

    # ECC checks
    if result.ecc and result.ecc.enabled:
        if result.ecc.uncorrectable_pages > 0:
            issues.append(
                ValidationIssue(
                    severity="ERROR",
                    code="ECC_UNCORRECTABLE_PAGES",
                    category="ECC Integrity",
                    message=f"{result.ecc.uncorrectable_pages} page(s) have uncorrectable ECC mismatches.",
                )
            )
        if result.ecc.single_bit_data_error_pages > 0:
            issues.append(
                ValidationIssue(
                    severity="WARNING",
                    code="ECC_SINGLE_BIT_DATA_ERRORS",
                    category="ECC Integrity",
                    message=f"{result.ecc.single_bit_data_error_pages} page(s) have single-bit correctable data errors.",
                )
            )
        if result.ecc.single_bit_ecc_error_pages > 0:
            issues.append(
                ValidationIssue(
                    severity="WARNING",
                    code="ECC_SINGLE_BIT_PARITY_ERRORS",
                    category="ECC Integrity",
                    message=f"{result.ecc.single_bit_ecc_error_pages} page(s) have single-bit ECC parity errors.",
                )
            )
        if result.ecc.spare_erased_written_pages > 0:
            issues.append(
                ValidationIssue(
                    severity="WARNING",
                    code="ECC_SPARE_ERASED_ON_WRITTEN_PAGES",
                    category="ECC Integrity",
                    message=(
                        f"{result.ecc.spare_erased_written_pages} written page(s) have all-erased ECC spare bytes."
                    ),
                )
            )

    # Backup block state checks
    if result.backup_blocks is not None:
        bk = result.backup_blocks
        if bk.state == "recovery_pending":
            issues.append(
                ValidationIssue(
                    severity="WARNING",
                    code="BACKUP_RECOVERY_PENDING",
                    category="Backup Blocks",
                    message=(
                        f"backup_block2 (block {bk.backup_block2}) indicates an interrupted erase-block write "
                        f"for target block {bk.target_block}; staged data resides in backup_block1 (block {bk.backup_block1}). "
                        "Read-only analysis does not perform recovery."
                    ),
                    structure=f"Backup Block 2 (Block {bk.backup_block2})",
                )
            )
        elif bk.state == "incomplete_backup":
            issues.append(
                ValidationIssue(
                    severity="WARNING",
                    code="BACKUP_INCOMPLETE",
                    category="Backup Blocks",
                    message=(
                        f"backup_block2 (block {bk.backup_block2}) has marker 1 set (target block {bk.target_block}) "
                        "while marker 2 is erased, indicating an interrupted backup staging."
                    ),
                    structure=f"Backup Block 2 (Block {bk.backup_block2})",
                )
            )

    # IFC & FAT checks
    fat = result.fat
    if fat is not None:
        if not fat.ifc_clusters:
            issues.append(
                ValidationIssue(
                    severity="ERROR",
                    code="NO_VALID_IFC_CLUSTERS",
                    category="IFC / FAT",
                    message="Superblock ifc_list contains no valid Indirect FAT Cluster pointers.",
                    structure="Superblock (Page 0)",
                    offset=0x50,
                )
            )
        for ifc_idx, ind_off, bad_ptr in fat.invalid_ifc_pointers:
            issues.append(
                ValidationIssue(
                    severity="ERROR",
                    code="INVALID_IFC_POINTER",
                    category="IFC / FAT",
                    message=(
                        f"Out-of-range cluster pointer {bad_ptr} in "
                        + (
                            f"superblock.ifc_list[{ifc_idx}]"
                            if ind_off == -1
                            else f"IFC[{ifc_idx}] entry {ind_off}"
                        )
                        + f" (clusters_per_card={geom.clusters_per_card})."
                    ),
                )
            )
        if fat.duplicate_fat_cluster_pointers:
            issues.append(
                ValidationIssue(
                    severity="ERROR",
                    code="DUPLICATE_FAT_CLUSTER_POINTERS",
                    category="IFC / FAT",
                    message=(
                        "Multiple IFC entries reference the same physical FAT cluster(s): "
                        + ", ".join(str(c) for c in fat.duplicate_fat_cluster_pointers)
                    ),
                )
            )
        for _ind_idx, fat_cl, _po, _lo in fat.fat_cluster_locations:
            if fat_cl >= sb.alloc_offset:
                issues.append(
                    ValidationIssue(
                        severity="ERROR",
                        code="FAT_OVERLAPS_ALLOCATABLE_AREA",
                        category="IFC / FAT",
                        message=(
                            f"Direct FAT cluster {fat_cl} lies at or above alloc_offset ({sb.alloc_offset})."
                        ),
                    )
                )
        if fat.space and fat.space.invalid_fat_entries > 0:
            issues.append(
                ValidationIssue(
                    severity="ERROR",
                    code="INVALID_FAT_ENTRIES",
                    category="IFC / FAT",
                    message=(
                        f"{fat.space.invalid_fat_entries} FAT entry/entries have high bit set "
                        "but reference clusters outside 0..alloc_end-1."
                    ),
                )
            )
        if fat.space and fat.space.free_stale_clusters > 0:
            issues.append(
                ValidationIssue(
                    severity="INFO",
                    code="FAT_STALE_FREE_LINKS",
                    category="IFC / FAT",
                    message=(
                        f"{fat.space.free_stale_clusters} free cluster(s) contain non-0x7FFFFFFF positive values "
                        "(stale deleted chain links; normal behavior in MCFS and treated as free by mcman_findfree2)."
                    ),
                )
            )
        if fat.cross_linked_clusters:
            sample = list(fat.cross_linked_clusters.items())[:10]
            detail = "; ".join(f"cluster {cl}: {', '.join(owners)}" for cl, owners in sample)
            issues.append(
                ValidationIssue(
                    severity="ERROR",
                    code="CROSS_LINKED_CLUSTERS",
                    category="Cluster Chains",
                    message=(
                        f"{len(fat.cross_linked_clusters)} cross-linked relative cluster(s) claimed by multiple owners "
                        f"({detail})."
                    ),
                )
            )
        if fat.orphaned_allocated_clusters:
            sample = ", ".join(str(c) for c in fat.orphaned_allocated_clusters[:16])
            suffix = "..." if len(fat.orphaned_allocated_clusters) > 16 else ""
            issues.append(
                ValidationIssue(
                    severity="WARNING",
                    code="ORPHANED_ALLOCATED_CLUSTERS",
                    category="Cluster Chains",
                    message=(
                        f"{len(fat.orphaned_allocated_clusters)} allocated cluster(s) in FAT are not reachable "
                        f"from the root directory tree (e.g., {sample}{suffix})."
                    ),
                )
            )

    # Directory tree validation
    if result.root_directory is not None:
        _validate_directory_node(
            node=result.root_directory,
            parent_cluster=sb.rootdir_cluster,
            parent_entry_index=0,
            is_root=True,
            result=result,
            issues=issues,
        )
    elif sb.magic_valid:
        issues.append(
            ValidationIssue(
                severity="ERROR",
                code="ROOT_DIRECTORY_UNREADABLE",
                category="Directory Consistency",
                message="Root directory could not be parsed from the memory card image.",
            )
        )

    return issues


def determine_overall_status(result: AnalysisResult) -> str:
    """Compute human-readable overall analysis status from validation issues."""
    if result.fatal_error:
        return "ERROR"
    if result.format_detection and result.format_detection.detected_format == "unsupported":
        return "UNSUPPORTED"
    if result.unformatted_card:
        return "UNFORMATTED"
    error_count = sum(1 for i in result.issues if i.severity == "ERROR")
    warn_count = sum(1 for i in result.issues if i.severity == "WARNING")
    if error_count > 0:
        return "INCONSISTENT / CORRUPTED"
    if warn_count > 0:
        return "VALID WITH WARNINGS"
    return "VALID"
