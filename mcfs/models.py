"""Data models for MCFS Analyser v1.0."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


def _hex_bytes(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)


def _hex_offset(offset: Optional[int]) -> Optional[str]:
    if offset is None:
        return None
    return f"0x{offset:08X}"


@dataclass
class FieldRecord:
    """Single parsed field inside an MCFS on-disk structure."""

    name: str
    absolute_offset: int
    logical_offset: Optional[int]
    relative_offset: int
    size: int
    raw_bytes: bytes
    interpreted_value: str
    description: str
    byte_order: str
    verification_status: str = "Verified"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "absolute_offset": self.absolute_offset,
            "absolute_offset_hex": _hex_offset(self.absolute_offset),
            "logical_offset": self.logical_offset,
            "logical_offset_hex": _hex_offset(self.logical_offset),
            "relative_offset": self.relative_offset,
            "relative_offset_hex": _hex_offset(self.relative_offset),
            "size": self.size,
            "raw_hex": _hex_bytes(self.raw_bytes),
            "interpreted_value": self.interpreted_value,
            "description": self.description,
            "byte_order": self.byte_order,
            "verification_status": self.verification_status,
        }


@dataclass
class StructureRecord:
    """Parsed MCFS structure with metadata and field-level breakdown."""

    name: str
    category: str
    absolute_offset: int
    logical_offset: Optional[int]
    size: int
    byte_order: str
    verification_status: str = "Verified"
    notes: list[str] = field(default_factory=list)
    fields: list[FieldRecord] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "absolute_offset": self.absolute_offset,
            "absolute_offset_hex": _hex_offset(self.absolute_offset),
            "logical_offset": self.logical_offset,
            "logical_offset_hex": _hex_offset(self.logical_offset),
            "size": self.size,
            "byte_order": self.byte_order,
            "verification_status": self.verification_status,
            "notes": list(self.notes),
            "fields": [f.to_dict() for f in self.fields],
        }


@dataclass
class FormatDetectionResult:
    """Result of ECC vs. non-ECC layout detection."""

    detected_format: str  # "ecc", "non-ecc", "ambiguous", "unsupported"
    effective_format: str  # "ecc", "non-ecc", "unknown"
    manual_override: Optional[str]
    extension_hint: Optional[str]
    physical_page_size: int
    logical_page_size: int
    spare_size: int
    confidence: str  # "high", "medium", "low", "override"
    evidence: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    unsupported_reason: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "detected_format": self.detected_format,
            "effective_format": self.effective_format,
            "manual_override": self.manual_override,
            "extension_hint": self.extension_hint,
            "physical_page_size": self.physical_page_size,
            "logical_page_size": self.logical_page_size,
            "spare_size": self.spare_size,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "warnings": list(self.warnings),
            "unsupported_reason": self.unsupported_reason,
        }


@dataclass
class SuperblockData:
    """Parsed fields from Page 0 Superblock (0x000..0x17F)."""

    magic_raw: bytes
    magic_valid: bool
    version_raw: bytes
    version_str: str
    version_major: Optional[int]
    version_minor: Optional[int]
    pagesize: int
    pages_per_cluster: int
    blocksize: int
    unused_0x2e: int
    clusters_per_card: int
    alloc_offset: int
    alloc_end_raw: int
    alloc_end_effective: int
    v11_alloc_end_adjusted: bool
    rootdir_cluster: int
    backup_block1: int
    backup_block2: int
    unused2_raw: bytes
    ifc_list: list[int]
    bad_block_list: list[int]
    # Extended / runtime-derived tail (0x150..0x17F)
    cardtype: int
    cardflags: int
    unused3_0x152: int
    cluster_size_field: int
    fat_entries_per_cluster_field: int
    field_0x15c: int  # clusters_per_block in ps2sdk, size_in_megs in MCA
    cardform_field: int
    rootdir_cluster2_field: int
    unknown1_field: int
    unknown2_field: int
    max_allocatable_clusters_field: int
    unknown3_field: int
    unknown4_field: int
    unknown5_field: int
    page0_tail_raw: bytes
    structure: StructureRecord

    def to_dict(self) -> dict[str, Any]:
        return {
            "magic_valid": self.magic_valid,
            "version": self.version_str,
            "version_major": self.version_major,
            "version_minor": self.version_minor,
            "pagesize": self.pagesize,
            "pages_per_cluster": self.pages_per_cluster,
            "blocksize": self.blocksize,
            "unused_0x2e": self.unused_0x2e,
            "clusters_per_card": self.clusters_per_card,
            "alloc_offset": self.alloc_offset,
            "alloc_end_raw": self.alloc_end_raw,
            "alloc_end_effective": self.alloc_end_effective,
            "v11_alloc_end_adjusted": self.v11_alloc_end_adjusted,
            "rootdir_cluster": self.rootdir_cluster,
            "backup_block1": self.backup_block1,
            "backup_block2": self.backup_block2,
            "ifc_list": list(self.ifc_list),
            "bad_block_list": list(self.bad_block_list),
            "extended_tail": {
                "cardtype": self.cardtype,
                "cardflags": self.cardflags,
                "unused3_0x152": self.unused3_0x152,
                "cluster_size_field": self.cluster_size_field,
                "fat_entries_per_cluster_field": self.fat_entries_per_cluster_field,
                "field_0x15c": self.field_0x15c,
                "cardform_field": self.cardform_field,
                "rootdir_cluster2_field": self.rootdir_cluster2_field,
                "unknown1_field": self.unknown1_field,
                "unknown2_field": self.unknown2_field,
                "max_allocatable_clusters_field": self.max_allocatable_clusters_field,
                "unknown3_field": self.unknown3_field,
                "unknown4_field": self.unknown4_field,
                "unknown5_field": self.unknown5_field,
            },
            "structure": self.structure.to_dict(),
        }


@dataclass
class GeometryInfo:
    """Physical and logical memory card geometry."""

    physical_page_size: int
    logical_page_size: int
    spare_size: int
    pages_per_cluster: int
    cluster_size: int
    pages_per_block: int
    clusters_per_block: int
    clusters_per_card: int
    total_pages_declared: int
    total_blocks_declared: int
    actual_image_size: Optional[int]
    expected_image_size: Optional[int]
    logical_card_size: int
    total_pages_actual: Optional[int]
    erase_byte: int
    computed_max_allocatable_clusters: Optional[int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "physical_page_size": self.physical_page_size,
            "logical_page_size": self.logical_page_size,
            "spare_size": self.spare_size,
            "pages_per_cluster": self.pages_per_cluster,
            "cluster_size": self.cluster_size,
            "pages_per_block": self.pages_per_block,
            "clusters_per_block": self.clusters_per_block,
            "clusters_per_card": self.clusters_per_card,
            "total_pages_declared": self.total_pages_declared,
            "total_blocks_declared": self.total_blocks_declared,
            "actual_image_size": self.actual_image_size,
            "expected_image_size": self.expected_image_size,
            "logical_card_size": self.logical_card_size,
            "total_pages_actual": self.total_pages_actual,
            "erase_byte": f"0x{self.erase_byte:02X}",
            "computed_max_allocatable_clusters": self.computed_max_allocatable_clusters,
        }


@dataclass
class RegionInfo:
    """Named physical/logical region on the memory card."""

    name: str
    start_cluster: int
    end_cluster: int  # inclusive
    start_page: int
    end_page: int  # inclusive
    physical_start_offset: int
    physical_end_offset: int  # exclusive
    logical_start_offset: int
    logical_end_offset: int  # exclusive
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "start_cluster": self.start_cluster,
            "end_cluster": self.end_cluster,
            "start_page": self.start_page,
            "end_page": self.end_page,
            "physical_start_offset": self.physical_start_offset,
            "physical_start_offset_hex": _hex_offset(self.physical_start_offset),
            "physical_end_offset": self.physical_end_offset,
            "physical_end_offset_hex": _hex_offset(self.physical_end_offset),
            "logical_start_offset": self.logical_start_offset,
            "logical_start_offset_hex": _hex_offset(self.logical_start_offset),
            "logical_end_offset": self.logical_end_offset,
            "logical_end_offset_hex": _hex_offset(self.logical_end_offset),
            "description": self.description,
        }


@dataclass
class EccPageError:
    """Details of a single page/slice ECC anomaly."""

    page_index: int
    physical_offset: int
    status: str  # "single_bit_data_error", "single_bit_ecc_error", "uncorrectable", "spare_erased", "truncated"
    slice_index: Optional[int]
    stored_ecc: bytes
    computed_ecc: bytes
    error_byte_offset: Optional[int] = None
    error_bit_index: Optional[int] = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "page_index": self.page_index,
            "physical_offset": self.physical_offset,
            "physical_offset_hex": _hex_offset(self.physical_offset),
            "status": self.status,
            "slice_index": self.slice_index,
            "stored_ecc_hex": _hex_bytes(self.stored_ecc),
            "computed_ecc_hex": _hex_bytes(self.computed_ecc),
            "error_byte_offset": self.error_byte_offset,
            "error_bit_index": self.error_bit_index,
            "note": self.note,
        }


@dataclass
class EccAnalysis:
    """Aggregate ECC scan results across an ECC memory card image."""

    enabled: bool
    total_pages_scanned: int
    erased_pages: int
    valid_pages: int
    valid_with_erased_spare_tail_pages: int
    spare_erased_written_pages: int
    single_bit_data_error_pages: int
    single_bit_ecc_error_pages: int
    uncorrectable_pages: int
    truncated_pages: int
    page0_spare_structure: Optional[StructureRecord] = None
    error_samples: list[EccPageError] = field(default_factory=list)
    total_error_records: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "total_pages_scanned": self.total_pages_scanned,
            "erased_pages": self.erased_pages,
            "valid_pages": self.valid_pages,
            "valid_with_erased_spare_tail_pages": self.valid_with_erased_spare_tail_pages,
            "spare_erased_written_pages": self.spare_erased_written_pages,
            "single_bit_data_error_pages": self.single_bit_data_error_pages,
            "single_bit_ecc_error_pages": self.single_bit_ecc_error_pages,
            "uncorrectable_pages": self.uncorrectable_pages,
            "truncated_pages": self.truncated_pages,
            "total_error_records": self.total_error_records,
            "page0_spare_structure": self.page0_spare_structure.to_dict() if self.page0_spare_structure else None,
            "error_samples": [e.to_dict() for e in self.error_samples],
        }


@dataclass
class BackupBlockAnalysis:
    """Analysis of backup_block1 and backup_block2 atomic write state."""

    backup_block1: int
    backup_block2: int
    state: str  # "clean", "incomplete_backup", "recovery_pending", "out_of_range", "unreadable"
    marker1_raw: Optional[int]
    marker2_raw: Optional[int]
    target_block: Optional[int]
    backup_block1_non_erased_pages: int
    backup_block1_total_pages: int
    structure: Optional[StructureRecord] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "backup_block1": self.backup_block1,
            "backup_block2": self.backup_block2,
            "state": self.state,
            "marker1_raw": self.marker1_raw,
            "marker1_raw_hex": f"0x{self.marker1_raw:08X}" if self.marker1_raw is not None else None,
            "marker2_raw": self.marker2_raw,
            "marker2_raw_hex": f"0x{self.marker2_raw:08X}" if self.marker2_raw is not None else None,
            "target_block": self.target_block,
            "backup_block1_non_erased_pages": self.backup_block1_non_erased_pages,
            "backup_block1_total_pages": self.backup_block1_total_pages,
            "structure": self.structure.to_dict() if self.structure else None,
        }


@dataclass
class IfcClusterData:
    """Parsed Indirect FAT Cluster."""

    ifc_index: int
    physical_cluster: int
    physical_offset: int
    logical_offset: int
    entries: list[int]
    active_fat_clusters: list[tuple[int, int]]  # (entry_index, physical_fat_cluster)
    structure: StructureRecord

    def to_dict(self) -> dict[str, Any]:
        return {
            "ifc_index": self.ifc_index,
            "physical_cluster": self.physical_cluster,
            "physical_offset": self.physical_offset,
            "physical_offset_hex": _hex_offset(self.physical_offset),
            "logical_offset": self.logical_offset,
            "logical_offset_hex": _hex_offset(self.logical_offset),
            "active_fat_cluster_count": len(self.active_fat_clusters),
            "active_fat_clusters": [
                {"indirect_offset": idx, "physical_fat_cluster": cl}
                for idx, cl in self.active_fat_clusters
            ],
            "structure": self.structure.to_dict(),
        }


@dataclass
class FatEntryInfo:
    """Single resolved FAT entry for a relative cluster."""

    relative_cluster: int
    physical_cluster: int
    fat_cluster: int
    fat_offset: int
    entry_physical_offset: int
    entry_logical_offset: int
    raw_bytes: bytes
    raw_value: int
    state: str  # "free_clean", "free_stale", "allocated_link", "allocated_eoc", "bad_cluster", "invalid_reference"
    next_cluster: Optional[int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "relative_cluster": self.relative_cluster,
            "physical_cluster": self.physical_cluster,
            "fat_cluster": self.fat_cluster,
            "fat_offset": self.fat_offset,
            "entry_physical_offset": self.entry_physical_offset,
            "entry_physical_offset_hex": _hex_offset(self.entry_physical_offset),
            "entry_logical_offset": self.entry_logical_offset,
            "entry_logical_offset_hex": _hex_offset(self.entry_logical_offset),
            "raw_hex": _hex_bytes(self.raw_bytes),
            "raw_value": self.raw_value,
            "raw_value_hex": f"0x{self.raw_value:08X}",
            "state": self.state,
            "next_cluster": self.next_cluster,
        }


@dataclass
class ClusterChainStep:
    """One hop in a traced FAT cluster chain."""

    relative_cluster: int
    physical_cluster: int
    fat_value: Optional[int]
    fat_entry_physical_offset: Optional[int]
    fat_entry_raw_bytes: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "relative_cluster": self.relative_cluster,
            "physical_cluster": self.physical_cluster,
            "fat_value": self.fat_value,
            "fat_value_hex": f"0x{self.fat_value:08X}" if self.fat_value is not None else None,
            "fat_entry_physical_offset": self.fat_entry_physical_offset,
            "fat_entry_physical_offset_hex": _hex_offset(self.fat_entry_physical_offset),
            "fat_entry_raw_hex": _hex_bytes(self.fat_entry_raw_bytes),
        }


@dataclass
class ClusterChainInfo:
    """Traced FAT chain for a file or directory."""

    owner_path: str
    owner_type: str  # "directory" or "file"
    start_relative_cluster: int
    steps: list[ClusterChainStep] = field(default_factory=list)
    termination_status: str = "eoc"  # "eoc", "empty_file", "cycle", "free_entry", "bad_cluster", "out_of_range", "unmapped_fat"
    cycle_target: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "owner_path": self.owner_path,
            "owner_type": self.owner_type,
            "start_relative_cluster": self.start_relative_cluster,
            "cluster_count": len(self.steps),
            "termination_status": self.termination_status,
            "cycle_target": self.cycle_target,
            "steps": [s.to_dict() for s in self.steps],
        }


@dataclass
class SpaceSummary:
    """Allocatable space accounting across the card."""

    total_allocatable_clusters: int
    total_allocatable_bytes: int
    allocated_clusters: int
    allocated_bytes: int
    free_clean_clusters: int
    free_stale_clusters: int
    total_free_clusters: int
    total_free_bytes: int
    bad_clusters: int
    bad_bytes: int
    invalid_fat_entries: int
    unmapped_clusters: int
    utilization_percent: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_allocatable_clusters": self.total_allocatable_clusters,
            "total_allocatable_bytes": self.total_allocatable_bytes,
            "allocated_clusters": self.allocated_clusters,
            "allocated_bytes": self.allocated_bytes,
            "free_clean_clusters": self.free_clean_clusters,
            "free_stale_clusters": self.free_stale_clusters,
            "total_free_clusters": self.total_free_clusters,
            "total_free_bytes": self.total_free_bytes,
            "bad_clusters": self.bad_clusters,
            "bad_bytes": self.bad_bytes,
            "invalid_fat_entries": self.invalid_fat_entries,
            "unmapped_clusters": self.unmapped_clusters,
            "utilization_percent": round(self.utilization_percent, 2),
        }


@dataclass
class FatAnalysis:
    """Complete two-level IFC/FAT structural analysis."""

    ifc_clusters: list[IfcClusterData] = field(default_factory=list)
    fat_cluster_locations: list[tuple[int, int, int, int]] = field(default_factory=list)  # (indirect_index, phys_cluster, phys_offset, log_offset)
    entries: dict[int, FatEntryInfo] = field(default_factory=dict)
    space: Optional[SpaceSummary] = None
    chains: list[ClusterChainInfo] = field(default_factory=list)
    cluster_owners: dict[int, list[str]] = field(default_factory=dict)
    cross_linked_clusters: dict[int, list[str]] = field(default_factory=dict)
    orphaned_allocated_clusters: list[int] = field(default_factory=list)
    duplicate_fat_cluster_pointers: list[int] = field(default_factory=list)
    invalid_ifc_pointers: list[tuple[int, int, int]] = field(default_factory=list)  # (ifc_index, indirect_offset, bad_cluster_ptr)

    def to_dict(self, full_tables: bool = False) -> dict[str, Any]:
        selected_entries: list[dict[str, Any]] = []
        for rel_idx in sorted(self.entries.keys()):
            entry = self.entries[rel_idx]
            if full_tables or entry.state != "free_clean":
                selected_entries.append(entry.to_dict())
        return {
            "ifc_clusters": [c.to_dict() for c in self.ifc_clusters],
            "fat_cluster_locations": [
                {
                    "indirect_index": idx,
                    "physical_cluster": pc,
                    "physical_offset": po,
                    "physical_offset_hex": _hex_offset(po),
                    "logical_offset": lo,
                    "logical_offset_hex": _hex_offset(lo),
                }
                for idx, pc, po, lo in self.fat_cluster_locations
            ],
            "space": self.space.to_dict() if self.space else None,
            "chains": [ch.to_dict() for ch in self.chains],
            "cross_linked_clusters": {str(k): v for k, v in sorted(self.cross_linked_clusters.items())},
            "orphaned_allocated_clusters": list(self.orphaned_allocated_clusters),
            "duplicate_fat_cluster_pointers": list(self.duplicate_fat_cluster_pointers),
            "invalid_ifc_pointers": [
                {"ifc_index": a, "indirect_offset": b, "target_cluster": c}
                for a, b, c in self.invalid_ifc_pointers
            ],
            "fat_entries_included": "all" if full_tables else "non_free_clean_only",
            "fat_entries": selected_entries,
        }


@dataclass
class DateTimeValue:
    """Decoded sceMcStDateTime timestamp (8 bytes)."""

    reserved: int
    second: int
    minute: int
    hour: int
    day: int
    month: int
    year: int
    raw_bytes: bytes

    def formatted(self) -> str:
        return f"{self.year:04d}-{self.month:02d}-{self.day:02d} {self.hour:02d}:{self.minute:02d}:{self.second:02d}"

    def is_valid_calendar(self) -> bool:
        if self.year == 0 and self.month == 0 and self.day == 0 and self.hour == 0 and self.minute == 0 and self.second == 0:
            return True
        if not (1 <= self.month <= 12):
            return False
        if not (1 <= self.day <= 31):
            return False
        if not (0 <= self.hour <= 23):
            return False
        if not (0 <= self.minute <= 59):
            return False
        if not (0 <= self.second <= 59):
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "reserved": self.reserved,
            "second": self.second,
            "minute": self.minute,
            "hour": self.hour,
            "day": self.day,
            "month": self.month,
            "year": self.year,
            "formatted": self.formatted(),
            "raw_hex": _hex_bytes(self.raw_bytes),
        }


@dataclass
class DirectoryEntryData:
    """Parsed 512-byte McFsEntry directory entry."""

    path: str
    parent_path: str
    entry_index: int
    relative_cluster: int
    physical_cluster: int
    physical_offset: int
    logical_offset: int
    mode: int
    mode_flags: list[str]
    unused_0x02: int
    length: int
    created: DateTimeValue
    cluster: int
    dir_entry: int
    modified: DateTimeValue
    attr: int
    unused2_raw: bytes
    name_raw: bytes
    name: str
    name_nul_terminated: bool
    unused3_raw: bytes
    exists: bool
    is_file: bool
    is_dir: bool
    is_dot_entry: bool
    is_closed: bool
    is_hidden: bool
    chain: Optional[ClusterChainInfo] = None
    structure: Optional[StructureRecord] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "parent_path": self.parent_path,
            "entry_index": self.entry_index,
            "relative_cluster": self.relative_cluster,
            "physical_cluster": self.physical_cluster,
            "physical_offset": self.physical_offset,
            "physical_offset_hex": _hex_offset(self.physical_offset),
            "logical_offset": self.logical_offset,
            "logical_offset_hex": _hex_offset(self.logical_offset),
            "mode": self.mode,
            "mode_hex": f"0x{self.mode:04X}",
            "mode_flags": list(self.mode_flags),
            "unused_0x02": self.unused_0x02,
            "length": self.length,
            "created": self.created.to_dict(),
            "cluster": self.cluster,
            "dir_entry": self.dir_entry,
            "modified": self.modified.to_dict(),
            "attr": self.attr,
            "name": self.name,
            "name_nul_terminated": self.name_nul_terminated,
            "exists": self.exists,
            "is_file": self.is_file,
            "is_dir": self.is_dir,
            "is_dot_entry": self.is_dot_entry,
            "is_closed": self.is_closed,
            "is_hidden": self.is_hidden,
            "chain": self.chain.to_dict() if self.chain else None,
            "structure": self.structure.to_dict() if self.structure else None,
        }


@dataclass
class DirectoryNode:
    """Hierarchical directory node for filesystem tree representation."""

    path: str
    relative_cluster: int
    declared_length: int
    chain: Optional[ClusterChainInfo]
    entries: list[DirectoryEntryData] = field(default_factory=list)
    subdirectories: list["DirectoryNode"] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "relative_cluster": self.relative_cluster,
            "declared_length": self.declared_length,
            "chain": self.chain.to_dict() if self.chain else None,
            "entries": [e.to_dict() for e in self.entries],
            "subdirectories": [s.to_dict() for s in self.subdirectories],
        }


@dataclass
class ValidationIssue:
    """Single structural or logical validation finding."""

    severity: str  # "ERROR", "WARNING", "INFO"
    code: str
    category: str
    message: str
    structure: Optional[str] = None
    offset: Optional[int] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "code": self.code,
            "category": self.category,
            "message": self.message,
            "structure": self.structure,
            "offset": self.offset,
            "offset_hex": _hex_offset(self.offset),
        }


@dataclass
class AnalysisResult:
    """Complete analysis output for a single memory card image or block device."""

    source_path: str
    source_type: str  # "file" or "block_device"
    analysis_timestamp_utc: str
    source_size: Optional[int]
    size_known: bool
    fatal_error: Optional[str] = None
    unformatted_card: bool = False
    format_detection: Optional[FormatDetectionResult] = None
    superblock: Optional[SuperblockData] = None
    geometry: Optional[GeometryInfo] = None
    regions: list[RegionInfo] = field(default_factory=list)
    ecc: Optional[EccAnalysis] = None
    backup_blocks: Optional[BackupBlockAnalysis] = None
    fat: Optional[FatAnalysis] = None
    root_directory: Optional[DirectoryNode] = None
    all_directory_entries: list[DirectoryEntryData] = field(default_factory=list)
    page1_note: Optional[str] = None
    issues: list[ValidationIssue] = field(default_factory=list)
    status: str = "UNKNOWN"

    def to_dict(self, full_tables: bool = False) -> dict[str, Any]:
        from . import APP_AUTHOR, APP_AUTHOR_URL, APP_TITLE

        return {
            "application": APP_TITLE,
            "author": APP_AUTHOR,
            "author_url": APP_AUTHOR_URL,
            "read_only": True,
            "source_path": self.source_path,
            "source_type": self.source_type,
            "analysis_timestamp_utc": self.analysis_timestamp_utc,
            "source_size": self.source_size,
            "size_known": self.size_known,
            "status": self.status,
            "fatal_error": self.fatal_error,
            "unformatted_card": self.unformatted_card,
            "format_detection": self.format_detection.to_dict() if self.format_detection else None,
            "geometry": self.geometry.to_dict() if self.geometry else None,
            "regions": [r.to_dict() for r in self.regions],
            "superblock": self.superblock.to_dict() if self.superblock else None,
            "ecc": self.ecc.to_dict() if self.ecc else None,
            "backup_blocks": self.backup_blocks.to_dict() if self.backup_blocks else None,
            "fat": self.fat.to_dict(full_tables=full_tables) if self.fat else None,
            "root_directory": self.root_directory.to_dict() if self.root_directory else None,
            "page1_note": self.page1_note,
            "issues": [i.to_dict() for i in self.issues],
        }
