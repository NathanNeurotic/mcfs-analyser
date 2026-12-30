"""Hexadecimal and field-level formatting helpers for MCFS Analyser v1.0.

All hexadecimal output strictly preserves the original on-disk byte sequence.
"""

from __future__ import annotations

from typing import Optional

from .models import FieldRecord, StructureRecord


def format_offset(offset: Optional[int]) -> str:
    """Format an integer byte offset as an 8-digit hexadecimal address."""
    if offset is None:
        return "N/A (ECC/spare area)"
    if offset < 0:
        return f"-0x{abs(offset):08X}"
    return f"0x{offset:08X}"


def format_raw_hex(data: bytes, max_inline_bytes: int = 32, indent: str = "         ") -> str:
    """Format raw bytes preserving exact on-disk order.

    For short fields (<= max_inline_bytes), returns a single space-separated line.
    For uniform long fields (e.g. 416 bytes of 0x00), shows the first 16 bytes
    followed by an explicit uniform-fill note so reports remain readable without
    hiding byte values. For non-uniform long fields, wraps at 16 bytes per line.
    """
    if not data:
        return "(empty)"

    if len(data) <= max_inline_bytes:
        return " ".join(f"{b:02X}" for b in data)

    first = data[0]
    if all(b == first for b in data):
        preview = " ".join(f"{b:02X}" for b in data[:16])
        return f"{preview} ... (all {len(data)} bytes are 0x{first:02X})"

    lines: list[str] = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        if i == 0:
            lines.append(hex_part)
        else:
            lines.append(f"{indent}{hex_part}")
    return "\n".join(lines)


def format_field_block(structure_name: str, field: FieldRecord) -> str:
    """Format a single FieldRecord in the required human-readable layout."""
    size_unit = "byte" if field.size == 1 else "bytes"
    lines = [
        f"Structure: {structure_name}",
        f"Field: {field.name}",
        f"Absolute Offset: {format_offset(field.absolute_offset)}",
        f"Logical Offset: {format_offset(field.logical_offset)}",
        f"Relative Offset: {format_offset(field.relative_offset)}",
        f"Size: {field.size} {size_unit}",
        f"Byte Order: {field.byte_order}",
        f"Verification: {field.verification_status}",
        f"Raw HEX: {format_raw_hex(field.raw_bytes)}",
        f"Interpreted Value: {field.interpreted_value}",
        f"Description: {field.description}",
    ]
    return "\n".join(lines)


def format_structure_section(structure: StructureRecord) -> str:
    """Format an entire StructureRecord with its header and every field."""
    lines = [
        f"--- Structure: {structure.name} ---",
        f"Category: {structure.category}",
        f"Absolute Physical Offset: {format_offset(structure.absolute_offset)}",
        f"Logical Data Offset: {format_offset(structure.logical_offset)}",
        f"Structure Size: {structure.size} bytes",
        f"Byte Order: {structure.byte_order}",
        f"Verification Status: {structure.verification_status}",
    ]
    for note in structure.notes:
        lines.append(f"Note: {note}")
    lines.append("")
    for idx, field in enumerate(structure.fields):
        lines.append(format_field_block(structure.name, field))
        if idx < len(structure.fields) - 1:
            lines.append("")
    return "\n".join(lines)
