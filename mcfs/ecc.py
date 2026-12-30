"""Verified PlayStation 2 Memory Card ECC calculation and read-only verification.

Algorithm verified across all four primary reference repositories:
  - ps2dev/ps2sdk: McDataChecksum() and mcman_correctdata() in iop/memorycard/mcman/src/main.c
  - ffgriever-pl/Memory-Card-Annihilator: CalculateECC() in MCA/iop/formatter.c
  - PCSX2/pcsx2: CalculateECC() in pcsx2/SIO/Memcard/MemoryCardFile.cpp
  - sd2psXtd/firmware: doc/mcfat-filesystem-spec.md

Each 512-byte page is divided into four 128-byte slices; each slice produces a
3-byte Hamming-like ECC record stored in the first 12 bytes of the 16-byte spare
area. This module is strictly read-only and never modifies input buffers.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .constants import (
    DEFAULT_PAGE_SIZE,
    ECC_BYTES_PER_SLICE,
    ECC_PAGE_SIZE,
    ECC_SLICE_SIZE,
    ECC_SLICES_PER_PAGE,
    ECC_SPARE_SIZE,
    ECC_TOTAL_BYTES_PER_PAGE,
    MCMAN_XORTABLE,
)
from .input_source import ImageSource
from .models import EccAnalysis, EccPageError, FieldRecord, StructureRecord


@dataclass(frozen=True)
class EccSliceResult:
    """Read-only verification result for a single 128-byte data slice."""

    slice_index: int
    status: str  # "valid", "single_bit_data_error", "single_bit_ecc_error", "uncorrectable"
    stored_ecc: bytes
    computed_ecc: bytes
    error_byte_offset: Optional[int] = None
    error_bit_index: Optional[int] = None


@dataclass(frozen=True)
class PageEccResult:
    """Read-only ECC verification result for one 512+16 byte physical page."""

    page_index: int
    status: str  # "erased", "valid", "spare_erased", "single_bit_data_error", "single_bit_ecc_error", "uncorrectable", "truncated"
    spare_tail_erased: bool
    slices: tuple[EccSliceResult, ...]


def calculate_ecc_128(chunk: bytes | memoryview) -> bytes:
    """Compute the 3-byte PS2 MCFS ECC for a 128-byte slice.

    Matches ps2sdk McDataChecksum() and MCA CalculateECC() bit-for-bit.
    """
    if len(chunk) != ECC_SLICE_SIZE:
        raise ValueError(f"ECC slice must be exactly {ECC_SLICE_SIZE} bytes, got {len(chunk)}.")
    xortable = MCMAN_XORTABLE
    c1 = 0
    c2 = 0
    c3 = 0
    for i in range(ECC_SLICE_SIZE):
        b = xortable[chunk[i]]
        c1 ^= b
        if b & 0x80:
            c2 ^= (~i) & 0xFF
            c3 ^= i
    return bytes(((~c1) & 0x77, (~c2) & 0x7F, (~c3) & 0x7F))


def calculate_page_ecc(page_data: bytes | memoryview) -> bytes:
    """Compute the 12-byte ECC (4 slices x 3 bytes) for a 512-byte page."""
    if len(page_data) != DEFAULT_PAGE_SIZE:
        raise ValueError(f"Page data must be exactly {DEFAULT_PAGE_SIZE} bytes, got {len(page_data)}.")
    view = memoryview(page_data)
    return (
        calculate_ecc_128(view[0:128])
        + calculate_ecc_128(view[128:256])
        + calculate_ecc_128(view[256:384])
        + calculate_ecc_128(view[384:512])
    )


def classify_ecc_128(
    chunk: bytes | memoryview,
    stored_ecc: bytes | memoryview,
    slice_index: int = 0,
) -> EccSliceResult:
    """Classify a 128-byte slice against its 3-byte stored ECC (read-only).

    Follows ps2sdk mcman_correctdata() syndrome logic without mutating data.
    """
    computed = calculate_ecc_128(chunk)
    s0, s1, s2 = stored_ecc[0], stored_ecc[1], stored_ecc[2]
    xor0 = s0 ^ computed[0]
    xor1 = s1 ^ computed[1]
    xor2 = s2 ^ computed[2]

    if xor0 == 0 and xor1 == 0 and xor2 == 0:
        return EccSliceResult(
            slice_index=slice_index,
            status="valid",
            stored_ecc=bytes(stored_ecc),
            computed_ecc=computed,
        )

    xor3 = xor1 ^ xor2
    xor4 = (xor0 & 0x0F) ^ (xor0 >> 4)

    if xor3 == 0x7F and xor4 == 0x07:
        if xor2 < 0x80:
            return EccSliceResult(
                slice_index=slice_index,
                status="single_bit_data_error",
                stored_ecc=bytes(stored_ecc),
                computed_ecc=computed,
                error_byte_offset=xor2,
                error_bit_index=(xor0 >> 4) & 0x07,
            )
        return EccSliceResult(
            slice_index=slice_index,
            status="uncorrectable",
            stored_ecc=bytes(stored_ecc),
            computed_ecc=computed,
        )

    bit_count = (xor3 & 0xFF).bit_count() + (xor4 & 0x0F).bit_count()
    if bit_count == 1:
        return EccSliceResult(
            slice_index=slice_index,
            status="single_bit_ecc_error",
            stored_ecc=bytes(stored_ecc),
            computed_ecc=computed,
        )

    return EccSliceResult(
        slice_index=slice_index,
        status="uncorrectable",
        stored_ecc=bytes(stored_ecc),
        computed_ecc=computed,
    )


def verify_page_spare(
    page_index: int,
    page_data: bytes | memoryview,
    spare: bytes | memoryview,
    erase_byte: int = 0xFF,
) -> PageEccResult:
    """Verify a 512-byte page and its 16-byte spare area without modifying bytes.

    Handles both real PS2 / ps2sdk / MCA spare layouts (bytes 12..15 = 0x00)
    and PCSX2 ConvertNoECCtoRAW layouts (bytes 0..11 = valid ECC, bytes 12..15 = 0xFF).
    """
    if len(page_data) < DEFAULT_PAGE_SIZE or len(spare) < ECC_SPARE_SIZE:
        return PageEccResult(
            page_index=page_index,
            status="truncated",
            spare_tail_erased=False,
            slices=(),
        )

    erased_page = bytes((erase_byte,)) * DEFAULT_PAGE_SIZE
    erased_spare = bytes((erase_byte,)) * ECC_SPARE_SIZE
    spare_tail_erased = spare[15] == erase_byte

    if bytes(page_data) == erased_page and bytes(spare) == erased_spare:
        return PageEccResult(
            page_index=page_index,
            status="erased",
            spare_tail_erased=True,
            slices=(),
        )

    if bytes(spare[:ECC_TOTAL_BYTES_PER_PAGE]) == bytes((erase_byte,)) * ECC_TOTAL_BYTES_PER_PAGE:
        # Written data page whose ECC bytes are all erased (unpopulated spare).
        # Still check if computed ECC happens to equal all erase_byte (rare, e.g. impossible since mask 0x77 != 0xFF).
        return PageEccResult(
            page_index=page_index,
            status="spare_erased",
            spare_tail_erased=spare_tail_erased,
            slices=(),
        )

    view = memoryview(page_data)
    spare_view = memoryview(spare)
    results: list[EccSliceResult] = []
    worst = "valid"
    severity_rank = {
        "valid": 0,
        "single_bit_ecc_error": 1,
        "single_bit_data_error": 2,
        "uncorrectable": 3,
    }

    for s_idx in range(ECC_SLICES_PER_PAGE):
        chunk = view[s_idx * ECC_SLICE_SIZE : (s_idx + 1) * ECC_SLICE_SIZE]
        ecc_slice = spare_view[s_idx * ECC_BYTES_PER_SLICE : (s_idx + 1) * ECC_BYTES_PER_SLICE]
        res = classify_ecc_128(chunk, ecc_slice, slice_index=s_idx)
        results.append(res)
        if severity_rank[res.status] > severity_rank[worst]:
            worst = res.status

    return PageEccResult(
        page_index=page_index,
        status=worst,
        spare_tail_erased=spare_tail_erased,
        slices=tuple(results),
    )


def build_page_spare_structure(
    page_index: int,
    page_data: bytes,
    spare: bytes,
    erase_byte: int = 0xFF,
) -> StructureRecord:
    """Build a detailed StructureRecord for a page's 16-byte spare / ECC area."""
    phys_base = page_index * ECC_PAGE_SIZE + DEFAULT_PAGE_SIZE
    fields: list[FieldRecord] = []
    notes = [
        "Physical spare area immediately following 512-byte page data in ECC images (512 + 16 bytes/page).",
        "ECC algorithm verified against ps2sdk McDataChecksum(), MCA CalculateECC(), and PCSX2 CalculateECC().",
    ]

    if len(page_data) == DEFAULT_PAGE_SIZE and len(spare) >= ECC_SPARE_SIZE:
        erased_page = bytes((erase_byte,)) * DEFAULT_PAGE_SIZE
        erased_spare = bytes((erase_byte,)) * ECC_SPARE_SIZE
        is_erased_page = (page_data == erased_page and spare[:ECC_SPARE_SIZE] == erased_spare)
        for s_idx in range(ECC_SLICES_PER_PAGE):
            rel = s_idx * ECC_BYTES_PER_SLICE
            stored = spare[rel : rel + ECC_BYTES_PER_SLICE]
            chunk = page_data[s_idx * ECC_SLICE_SIZE : (s_idx + 1) * ECC_SLICE_SIZE]
            res = classify_ecc_128(chunk, stored, slice_index=s_idx)
            comp_hex = " ".join(f"{b:02X}" for b in res.computed_ecc)
            if is_erased_page:
                interp = f"Erased flash spare (0x{erase_byte:02X}; ECC check skipped on erased page)"
            elif res.status == "valid":
                interp = f"Valid ECC (matches computed {comp_hex})"
            elif res.status == "single_bit_data_error":
                interp = (
                    f"Single-bit data error at slice byte {res.error_byte_offset}, "
                    f"bit {res.error_bit_index} (computed {comp_hex})"
                )
            elif res.status == "single_bit_ecc_error":
                interp = f"Single-bit ECC parity error (computed {comp_hex})"
            else:
                interp = f"Uncorrectable ECC mismatch (computed {comp_hex})"

            fields.append(
                FieldRecord(
                    name=f"ECC Slice {s_idx} (bytes 0x{s_idx * 128:03X}..0x{(s_idx + 1) * 128 - 1:03X})",
                    absolute_offset=phys_base + rel,
                    logical_offset=None,
                    relative_offset=rel,
                    size=ECC_BYTES_PER_SLICE,
                    raw_bytes=stored,
                    interpreted_value=interp,
                    description=f"3-byte ECC record covering 128-byte data slice {s_idx} of page {page_index}.",
                    byte_order="N/A (3-byte ECC tuple: col_parity, line_parity_0, line_parity_1)",
                    verification_status="Verified",
                )
            )

        tail = spare[12:16]
        if tail == b"\x00\x00\x00\x00":
            tail_interp = "0x00000000 (standard PS2/ps2sdk/MCA written spare padding)"
        elif tail == b"\xff\xff\xff\xff":
            tail_interp = "0xFFFFFFFF (erased spare tail; also written by PCSX2 ConvertNoECCtoRAW)"
        else:
            tail_interp = "Non-standard spare tail bytes"

        fields.append(
            FieldRecord(
                name="Spare Unused / Tail Bytes",
                absolute_offset=phys_base + 12,
                logical_offset=None,
                relative_offset=12,
                size=4,
                raw_bytes=tail,
                interpreted_value=tail_interp,
                description=(
                    "Remaining 4 spare bytes after the 12 ECC bytes. ps2sdk McReadPage checks "
                    f"spare[15] == 0x{erase_byte:02X} to detect erased pages."
                ),
                byte_order="N/A (raw spare bytes)",
                verification_status="Verified",
            )
        )

    return StructureRecord(
        name=f"Page {page_index} Spare / ECC Area",
        category="ecc_spare",
        absolute_offset=phys_base,
        logical_offset=None,
        size=min(len(spare), ECC_SPARE_SIZE),
        byte_order="N/A (ECC parity tuples and raw spare bytes)",
        verification_status="Verified",
        notes=notes,
        fields=fields,
    )


def scan_image_ecc(
    source: ImageSource,
    total_pages: int,
    erase_byte: int = 0xFF,
    max_error_samples: int = 64,
) -> EccAnalysis:
    """Scan all physical pages of an ECC image and verify every 128-byte ECC slice.

    Reads in 256-page buffered chunks for performance while remaining strictly
    read-only and bounded in memory.
    """
    erased_pages = 0
    valid_pages = 0
    valid_with_erased_spare_tail = 0
    spare_erased_written_pages = 0
    single_bit_data_pages = 0
    single_bit_ecc_pages = 0
    uncorrectable_pages = 0
    truncated_pages = 0
    error_samples: list[EccPageError] = []
    total_error_records = 0
    page0_spare_struct: Optional[StructureRecord] = None

    erased_page_bytes = bytes((erase_byte,)) * DEFAULT_PAGE_SIZE
    erased_spare_bytes = bytes((erase_byte,)) * ECC_SPARE_SIZE
    erased_ecc12_bytes = bytes((erase_byte,)) * ECC_TOTAL_BYTES_PER_PAGE

    chunk_pages = 256
    scanned = 0

    for start_page in range(0, total_pages, chunk_pages):
        count = min(chunk_pages, total_pages - start_page)
        raw_chunk = source.read_at(start_page * ECC_PAGE_SIZE, count * ECC_PAGE_SIZE)
        mv = memoryview(raw_chunk)

        for rel_p in range(count):
            page_idx = start_page + rel_p
            p_off = rel_p * ECC_PAGE_SIZE
            p_end = p_off + ECC_PAGE_SIZE
            if p_end > len(raw_chunk):
                truncated_pages += 1
                scanned += 1
                total_error_records += 1
                if len(error_samples) < max_error_samples:
                    error_samples.append(
                        EccPageError(
                            page_index=page_idx,
                            physical_offset=page_idx * ECC_PAGE_SIZE,
                            status="truncated",
                            slice_index=None,
                            stored_ecc=b"",
                            computed_ecc=b"",
                            note="Physical page extends past end of image.",
                        )
                    )
                continue

            page_data = mv[p_off : p_off + DEFAULT_PAGE_SIZE]
            spare = mv[p_off + DEFAULT_PAGE_SIZE : p_end]

            if page_idx == 0:
                page0_spare_struct = build_page_spare_structure(
                    0, bytes(page_data), bytes(spare), erase_byte=erase_byte
                )

            scanned += 1

            # Fast path for erased pages (avoids computing ECC on empty flash)
            if page_data == erased_page_bytes and spare == erased_spare_bytes:
                erased_pages += 1
                continue

            if spare[:ECC_TOTAL_BYTES_PER_PAGE] == erased_ecc12_bytes:
                spare_erased_written_pages += 1
                total_error_records += 1
                if len(error_samples) < max_error_samples:
                    error_samples.append(
                        EccPageError(
                            page_index=page_idx,
                            physical_offset=page_idx * ECC_PAGE_SIZE + DEFAULT_PAGE_SIZE,
                            status="spare_erased",
                            slice_index=None,
                            stored_ecc=bytes(spare[:ECC_TOTAL_BYTES_PER_PAGE]),
                            computed_ecc=calculate_page_ecc(page_data),
                            note="Written page has all-erased ECC spare bytes.",
                        )
                    )
                continue

            page_res = verify_page_spare(page_idx, page_data, spare, erase_byte=erase_byte)
            if page_res.status == "valid":
                valid_pages += 1
                if page_res.spare_tail_erased:
                    valid_with_erased_spare_tail += 1
            elif page_res.status == "single_bit_data_error":
                single_bit_data_pages += 1
                for sl in page_res.slices:
                    if sl.status != "valid":
                        total_error_records += 1
                        if len(error_samples) < max_error_samples:
                            error_samples.append(
                                EccPageError(
                                    page_index=page_idx,
                                    physical_offset=page_idx * ECC_PAGE_SIZE + DEFAULT_PAGE_SIZE + sl.slice_index * 3,
                                    status=sl.status,
                                    slice_index=sl.slice_index,
                                    stored_ecc=sl.stored_ecc,
                                    computed_ecc=sl.computed_ecc,
                                    error_byte_offset=sl.error_byte_offset,
                                    error_bit_index=sl.error_bit_index,
                                    note=f"Single-bit data error at slice byte {sl.error_byte_offset}, bit {sl.error_bit_index}.",
                                )
                            )
            elif page_res.status == "single_bit_ecc_error":
                single_bit_ecc_pages += 1
                for sl in page_res.slices:
                    if sl.status != "valid":
                        total_error_records += 1
                        if len(error_samples) < max_error_samples:
                            error_samples.append(
                                EccPageError(
                                    page_index=page_idx,
                                    physical_offset=page_idx * ECC_PAGE_SIZE + DEFAULT_PAGE_SIZE + sl.slice_index * 3,
                                    status=sl.status,
                                    slice_index=sl.slice_index,
                                    stored_ecc=sl.stored_ecc,
                                    computed_ecc=sl.computed_ecc,
                                    note="Single-bit parity error inside 3-byte ECC record.",
                                )
                            )
            else:
                uncorrectable_pages += 1
                for sl in page_res.slices:
                    if sl.status != "valid":
                        total_error_records += 1
                        if len(error_samples) < max_error_samples:
                            error_samples.append(
                                EccPageError(
                                    page_index=page_idx,
                                    physical_offset=page_idx * ECC_PAGE_SIZE + DEFAULT_PAGE_SIZE + sl.slice_index * 3,
                                    status=sl.status,
                                    slice_index=sl.slice_index,
                                    stored_ecc=sl.stored_ecc,
                                    computed_ecc=sl.computed_ecc,
                                    note="Uncorrectable multi-bit ECC mismatch.",
                                )
                            )

    return EccAnalysis(
        enabled=True,
        total_pages_scanned=scanned,
        erased_pages=erased_pages,
        valid_pages=valid_pages,
        valid_with_erased_spare_tail_pages=valid_with_erased_spare_tail,
        spare_erased_written_pages=spare_erased_written_pages,
        single_bit_data_error_pages=single_bit_data_pages,
        single_bit_ecc_error_pages=single_bit_ecc_pages,
        uncorrectable_pages=uncorrectable_pages,
        truncated_pages=truncated_pages,
        page0_spare_structure=page0_spare_struct,
        error_samples=error_samples,
        total_error_records=total_error_records,
    )
