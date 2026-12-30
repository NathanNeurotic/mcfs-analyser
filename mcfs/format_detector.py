"""ECC vs. non-ECC format detection for PlayStation 2 memory card images.

Combines file extension hints with structural verification:
  1. Superblock geometry vs. total image size.
  2. Page 0 ECC checksum verification at physical offset 0x200..0x20B.
  3. Stride probing of Root Directory ('.' / '..') and IFC clusters at 528 vs 512 bytes/page.
  4. Standard power-of-two PS2 card sizes (handling the 8,650,752-byte divisibility-by-both trap).
  5. Explicit manual format override when automatic detection is ambiguous.
"""

from __future__ import annotations

import struct
from typing import Optional

from .constants import (
    DEFAULT_PAGE_SIZE,
    DEXDRIVE_MAGIC,
    ECC_EXTENSIONS,
    ECC_PAGE_SIZE,
    ECC_SPARE_SIZE,
    NON_ECC_EXTENSIONS,
    PS1_CARD_SIZE,
    PS1_MAGIC,
    PSV_MAGIC,
    STANDARD_CARD_SIZES_MB,
    SUPERBLOCK_MAGIC,
    VGS_MAGIC,
)
from .ecc import calculate_page_ecc
from .input_source import ImageSource
from .models import FormatDetectionResult


def _probe_root_and_ifc(
    source: ImageSource,
    physical_page_size: int,
    pages_per_cluster: int,
    alloc_offset: int,
    clusters_per_card: int,
    ifc0: int,
) -> tuple[bool, bool]:
    """Probe whether root directory '.' / '..' and IFC[0] look valid at the given page stride."""
    root_ok = False
    ifc_ok = False

    if pages_per_cluster > 0 and alloc_offset > 0:
        root_page = alloc_offset * pages_per_cluster
        p0, _ = source.read_logical_page(root_page, physical_page_size, DEFAULT_PAGE_SIZE)
        p1, _ = source.read_logical_page(root_page + 1, physical_page_size, DEFAULT_PAGE_SIZE)
        if len(p0) == DEFAULT_PAGE_SIZE and len(p1) == DEFAULT_PAGE_SIZE:
            mode0 = struct.unpack_from("<H", p0, 0)[0]
            name0 = p0[0x40:0x60].split(b"\x00", 1)[0]
            name1 = p1[0x40:0x60].split(b"\x00", 1)[0]
            if name0 == b"." and name1 == b".." and (mode0 & 0x8020) == 0x8020:
                root_ok = True

    if pages_per_cluster > 0 and 0 < ifc0 < clusters_per_card:
        ifc_cluster_data = source.read_cluster(ifc0, pages_per_cluster, physical_page_size, DEFAULT_PAGE_SIZE)
        if len(ifc_cluster_data) >= 8:
            fat0 = struct.unpack_from("<I", ifc_cluster_data, 0)[0]
            if 0 < fat0 < clusters_per_card and fat0 != ifc0:
                ifc_ok = True

    return root_ok, ifc_ok


def detect_format(
    source: ImageSource,
    manual_override: Optional[str] = None,
) -> FormatDetectionResult:
    """Detect whether the input source uses ECC (528 B/page) or non-ECC (512 B/page) layout."""
    evidence: list[str] = []
    warnings: list[str] = []

    ext = source.extension
    if ext in ECC_EXTENSIONS:
        ext_hint: Optional[str] = "ecc"
        evidence.append(f"File extension '{ext}' hints at ECC layout (512 + 16 bytes/page).")
    elif ext in NON_ECC_EXTENSIONS:
        ext_hint = "non-ecc"
        evidence.append(f"File extension '{ext}' hints at non-ECC layout (512 bytes/page).")
    else:
        ext_hint = None
        if source.source_type == "block_device":
            evidence.append("Block device input has no file extension hint.")
        elif ext:
            evidence.append(f"File extension '{ext}' has no standard ECC/non-ECC hint.")
        else:
            evidence.append("Input path has no file extension hint.")

    header = source.read_at(0, ECC_PAGE_SIZE)
    if not header:
        return FormatDetectionResult(
            detected_format="unsupported",
            effective_format="unknown",
            manual_override=manual_override,
            extension_hint=ext_hint,
            physical_page_size=DEFAULT_PAGE_SIZE,
            logical_page_size=DEFAULT_PAGE_SIZE,
            spare_size=0,
            confidence="low",
            evidence=evidence + ["Input source is empty (0 bytes)."],
            warnings=warnings,
            unsupported_reason="Input source is empty (0 bytes).",
        )

    # Check known non-PS2 memory card formats/containers (verified in MCA formatter.c & PCSX2)
    unsupported_reason: Optional[str] = None
    if header.startswith(DEXDRIVE_MAGIC):
        unsupported_reason = "Detected DexDrive (.gme) PS1 memory card container ('123-456-STD'), not PS2 MCFS."
    elif header.startswith(VGS_MAGIC):
        unsupported_reason = "Detected Virtual Game Station (.mem) PS1 memory card container ('VgsM'), not PS2 MCFS."
    elif header.startswith(PSV_MAGIC):
        unsupported_reason = "Detected PS3/PSMag (.psv) save container ('PSV'), not raw PS2 MCFS."
    elif header.startswith(PS1_MAGIC) and source.size == PS1_CARD_SIZE:
        unsupported_reason = "Detected 128 KiB PlayStation 1 memory card image ('MC' magic), not PS2 MCFS."

    if unsupported_reason is not None and manual_override is None:
        evidence.append(unsupported_reason)
        return FormatDetectionResult(
            detected_format="unsupported",
            effective_format="unknown",
            manual_override=None,
            extension_hint=ext_hint,
            physical_page_size=DEFAULT_PAGE_SIZE,
            logical_page_size=DEFAULT_PAGE_SIZE,
            spare_size=0,
            confidence="high",
            evidence=evidence,
            warnings=warnings,
            unsupported_reason=unsupported_reason,
        )

    ecc_score = 0
    non_ecc_score = 0
    strong_structural_format: Optional[str] = None

    has_superblock = len(header) >= DEFAULT_PAGE_SIZE and header[:28] == SUPERBLOCK_MAGIC
    is_all_ff = len(header) >= DEFAULT_PAGE_SIZE and all(b == 0xFF for b in header[:DEFAULT_PAGE_SIZE])
    is_all_00 = len(header) >= DEFAULT_PAGE_SIZE and all(b == 0x00 for b in header[:DEFAULT_PAGE_SIZE])

    # Signal B: Page 0 ECC checksum at physical bytes 0x200..0x20B
    if len(header) >= ECC_PAGE_SIZE and not (is_all_ff or is_all_00):
        expected_ecc = calculate_page_ecc(header[:DEFAULT_PAGE_SIZE])
        stored_ecc = header[DEFAULT_PAGE_SIZE : DEFAULT_PAGE_SIZE + 12]
        if stored_ecc == expected_ecc:
            ecc_score += 10
            strong_structural_format = "ecc"
            evidence.append(
                "Page 0 bytes 0x200..0x20B match computed 12-byte PS2 ECC for Page 0 (conclusive ECC layout)."
            )

    # Signal A & Signal C: Superblock geometry vs. image size + Root/IFC stride probe
    if has_superblock:
        pagesize, pages_per_cluster, _blocksize, _unk1, clusters_per_card, alloc_offset = struct.unpack_from(
            "<HHHHII", header, 0x28
        )
        ifc0 = struct.unpack_from("<I", header, 0x50)[0]
        if pagesize == DEFAULT_PAGE_SIZE and pages_per_cluster > 0 and clusters_per_card > 0:
            expected_pages = clusters_per_card * pages_per_cluster
            expected_ecc_size = expected_pages * ECC_PAGE_SIZE
            expected_non_ecc_size = expected_pages * DEFAULT_PAGE_SIZE

            if source.size_known and source.size is not None:
                if source.size == expected_ecc_size:
                    ecc_score += 8
                    if strong_structural_format is None:
                        strong_structural_format = "ecc"
                    evidence.append(
                        f"Image size ({source.size:,} bytes) matches declared geometry "
                        f"{expected_pages:,} pages x 528 bytes (ECC)."
                    )
                elif source.size == expected_non_ecc_size:
                    non_ecc_score += 8
                    if strong_structural_format is None:
                        strong_structural_format = "non-ecc"
                    evidence.append(
                        f"Image size ({source.size:,} bytes) matches declared geometry "
                        f"{expected_pages:,} pages x 512 bytes (non-ECC)."
                    )

            root_528, ifc_528 = _probe_root_and_ifc(
                source, ECC_PAGE_SIZE, pages_per_cluster, alloc_offset, clusters_per_card, ifc0
            )
            root_512, ifc_512 = _probe_root_and_ifc(
                source, DEFAULT_PAGE_SIZE, pages_per_cluster, alloc_offset, clusters_per_card, ifc0
            )
            if root_528 and not root_512:
                ecc_score += 8
                strong_structural_format = "ecc"
                evidence.append("Root directory '.'/'..' entries located cleanly at 528-byte ECC page stride.")
            elif root_512 and not root_528:
                non_ecc_score += 8
                strong_structural_format = "non-ecc"
                evidence.append("Root directory '.'/'..' entries located cleanly at 512-byte non-ECC page stride.")

            if ifc_528 and not ifc_512:
                ecc_score += 4
                evidence.append("Indirect FAT cluster 0 contains valid FAT pointers at 528-byte ECC page stride.")
            elif ifc_512 and not ifc_528:
                non_ecc_score += 4
                evidence.append("Indirect FAT cluster 0 contains valid FAT pointers at 512-byte non-ECC page stride.")

    # Signal D: Standard power-of-two PS2 card sizes and page-size divisibility
    if source.size_known and source.size is not None and source.size > 0:
        matched_std_ecc = False
        matched_std_non_ecc = False
        for mb in STANDARD_CARD_SIZES_MB:
            pages = mb * 2048  # 1 MiB = 2048 x 512-byte pages
            if source.size == pages * ECC_PAGE_SIZE:
                matched_std_ecc = True
                ecc_score += 6
                evidence.append(
                    f"Image size ({source.size:,} bytes) matches standard {mb} MiB ECC card "
                    f"({pages:,} pages x 528 bytes)."
                )
            if source.size == pages * DEFAULT_PAGE_SIZE:
                matched_std_non_ecc = True
                non_ecc_score += 6
                evidence.append(
                    f"Image size ({source.size:,} bytes) matches standard {mb} MiB non-ECC card "
                    f"({pages:,} pages x 512 bytes)."
                )

        if not matched_std_ecc and not matched_std_non_ecc:
            div_528 = (source.size % ECC_PAGE_SIZE) == 0
            div_512 = (source.size % DEFAULT_PAGE_SIZE) == 0
            if div_528 and not div_512:
                ecc_score += 3
                evidence.append(f"Image size ({source.size:,} bytes) is divisible by 528 but not 512.")
            elif div_512 and not div_528:
                non_ecc_score += 3
                evidence.append(f"Image size ({source.size:,} bytes) is divisible by 512 but not 528.")
            elif div_528 and div_512:
                evidence.append(
                    f"Image size ({source.size:,} bytes) is divisible by both 512 and 528 (size alone is ambiguous)."
                )
            else:
                evidence.append(
                    f"Image size ({source.size:,} bytes) is not evenly divisible by 512 or 528."
                )

    # Determine automatic detection outcome
    if ecc_score > non_ecc_score and ecc_score >= 3:
        detected = "ecc"
        confidence = "high" if ecc_score >= 6 else "medium"
    elif non_ecc_score > ecc_score and non_ecc_score >= 3:
        detected = "non-ecc"
        confidence = "high" if non_ecc_score >= 6 else "medium"
    elif ext_hint is not None:
        detected = ext_hint
        confidence = "low"
        warnings.append(
            f"Structural format signals were inconclusive; falling back to file extension hint ('{ext_hint}'). "
            "Use --format ecc or --format non-ecc to override if needed."
        )
    else:
        detected = "ambiguous"
        confidence = "low"
        warnings.append(
            "Unable to determine ECC vs. non-ECC layout unambiguously from structure, size, or extension. "
            "Use --format ecc or --format non-ecc to specify the layout explicitly."
        )

    # Warn if extension hint contradicts structural detection
    if ext_hint is not None and detected in ("ecc", "non-ecc") and ext_hint != detected and (ecc_score >= 6 or non_ecc_score >= 6):
        warnings.append(
            f"File extension '{ext}' suggests '{ext_hint}', but structural analysis indicates '{detected}'. "
            "Using structurally verified layout."
        )

    # Apply explicit manual override if provided
    if manual_override in ("ecc", "non-ecc"):
        effective = manual_override
        if detected in ("ecc", "non-ecc") and detected != manual_override:
            warnings.append(
                f"Manual format override '--format {manual_override}' differs from auto-detected format '{detected}'."
            )
        evidence.append(f"Manual format override applied: '{manual_override}'.")
        confidence = "override"
    else:
        effective = detected if detected in ("ecc", "non-ecc") else "non-ecc"

    if effective == "ecc":
        phys_page = ECC_PAGE_SIZE
        spare_size = ECC_SPARE_SIZE
    else:
        phys_page = DEFAULT_PAGE_SIZE
        spare_size = 0

    return FormatDetectionResult(
        detected_format=detected,
        effective_format=effective if detected != "ambiguous" or manual_override else "non-ecc",
        manual_override=manual_override,
        extension_hint=ext_hint,
        physical_page_size=phys_page,
        logical_page_size=DEFAULT_PAGE_SIZE,
        spare_size=spare_size,
        confidence=confidence,
        evidence=evidence,
        warnings=warnings,
        unsupported_reason=unsupported_reason,
    )
