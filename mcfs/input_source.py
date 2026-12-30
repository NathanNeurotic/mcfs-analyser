"""Strictly read-only input source abstraction for files and block devices.

All sources are opened exclusively in binary read-only mode ('rb'). This module
never opens any source for writing, never truncates, and never issues mutating
device ioctls.
"""

from __future__ import annotations

import glob
import os
import stat
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Optional

from .constants import DEFAULT_PAGE_SIZE, ECC_EXTENSIONS, NON_ECC_EXTENSIONS


@dataclass(frozen=True)
class TargetSpec:
    """Resolved input target for analysis."""

    path: str
    source_type: str  # "file" or "block_device"
    error: Optional[str] = None


def physical_offset_for_page(page_index: int, physical_page_size: int) -> int:
    """Return physical byte offset of the start of a given page."""
    return page_index * physical_page_size


def logical_offset_for_page(page_index: int, logical_page_size: int = DEFAULT_PAGE_SIZE) -> int:
    """Return logical data byte offset of the start of a given page."""
    return page_index * logical_page_size


def physical_offset_for_logical_byte(
    logical_offset: int,
    physical_page_size: int,
    logical_page_size: int = DEFAULT_PAGE_SIZE,
) -> int:
    """Translate a logical data byte offset into its exact physical byte offset.

    In ECC layouts (528-byte physical pages, 512-byte logical pages), every page
    boundary inserts 16 spare bytes. This function preserves exact alignment across
    multi-page structures such as 1024-byte IFC, FAT, and directory clusters.
    """
    if logical_page_size <= 0:
        return logical_offset
    page_idx = logical_offset // logical_page_size
    in_page = logical_offset % logical_page_size
    return page_idx * physical_page_size + in_page


def _probe_block_device_size(fh: BinaryIO) -> Optional[int]:
    """Attempt to determine block device size in bytes using strictly read-only calls."""
    # Method 1: seek to end (works on Linux block devices and regular files)
    try:
        current = fh.tell()
        fh.seek(0, os.SEEK_END)
        end_pos = fh.tell()
        fh.seek(current, os.SEEK_SET)
        if end_pos > 0:
            return end_pos
    except OSError:
        pass

    # Method 2: Linux BLKGETSIZE64 ioctl (read-only query)
    try:
        import fcntl  # POSIX only

        BLKGETSIZE64 = 0x80081272
        buf = bytearray(8)
        fcntl.ioctl(fh.fileno(), BLKGETSIZE64, buf)
        size = struct.unpack("<Q", buf)[0]
        if size > 0:
            return int(size)
    except (ImportError, OSError, ValueError):
        pass

    return None


def _is_windows_device_path(path: str) -> bool:
    return path.startswith("\\\\.\\") or path.startswith("//./")


class ImageSource:
    """Read-only random-access reader for memory card images and block devices."""

    def __init__(self, path: str, source_type: str = "file") -> None:
        self.path = path
        self.source_type = source_type
        self._fh: Optional[BinaryIO] = None
        self.size: Optional[int] = None
        self.size_known: bool = False

    def __enter__(self) -> "ImageSource":
        self.open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def open(self) -> None:
        """Open the input source in strict read-only binary mode."""
        if self._fh is not None:
            return
        # Strictly read-only: never use 'r+b', 'wb', or any write mode.
        self._fh = open(self.path, "rb")
        try:
            st = os.fstat(self._fh.fileno())
            if stat.S_ISBLK(st.st_mode):
                self.source_type = "block_device"
                probed = _probe_block_device_size(self._fh)
                if probed is not None:
                    self.size = probed
                    self.size_known = True
                else:
                    self.size = None
                    self.size_known = False
            elif _is_windows_device_path(self.path):
                self.source_type = "block_device"
                probed = _probe_block_device_size(self._fh)
                if probed is not None:
                    self.size = probed
                    self.size_known = True
                else:
                    self.size = None
                    self.size_known = False
            else:
                if st.st_size >= 0:
                    self.size = int(st.st_size)
                    self.size_known = True
                else:
                    probed = _probe_block_device_size(self._fh)
                    self.size = probed
                    self.size_known = probed is not None
        except OSError:
            probed = _probe_block_device_size(self._fh)
            self.size = probed
            self.size_known = probed is not None

    def close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None

    @property
    def extension(self) -> str:
        """Lowercase file extension, or empty string for block devices."""
        if self.source_type == "block_device":
            return ""
        return Path(self.path).suffix.lower()

    def read_at(self, offset: int, length: int) -> bytes:
        """Read up to `length` bytes starting at `offset` (strictly read-only).

        Returns fewer than `length` bytes if EOF is reached or offset is beyond EOF.
        """
        if self._fh is None:
            raise RuntimeError("ImageSource is not open.")
        if offset < 0 or length <= 0:
            return b""
        if self.size_known and self.size is not None and offset >= self.size:
            return b""
        try:
            self._fh.seek(offset, os.SEEK_SET)
            return self._fh.read(length)
        except OSError:
            return b""

    def read_physical_page(self, page_index: int, physical_page_size: int) -> bytes:
        """Read a complete physical page (data + spare if ECC)."""
        if page_index < 0 or physical_page_size <= 0:
            return b""
        return self.read_at(page_index * physical_page_size, physical_page_size)

    def read_logical_page(
        self,
        page_index: int,
        physical_page_size: int,
        logical_page_size: int = DEFAULT_PAGE_SIZE,
    ) -> tuple[bytes, bytes]:
        """Read a page and split it into (logical_data, spare_bytes)."""
        raw = self.read_physical_page(page_index, physical_page_size)
        data = raw[:logical_page_size]
        spare = raw[logical_page_size:physical_page_size] if physical_page_size > logical_page_size else b""
        return data, spare

    def read_cluster(
        self,
        physical_cluster: int,
        pages_per_cluster: int,
        physical_page_size: int,
        logical_page_size: int = DEFAULT_PAGE_SIZE,
    ) -> bytes:
        """Read all logical data bytes for an absolute physical cluster."""
        if physical_cluster < 0 or pages_per_cluster <= 0:
            return b""
        start_page = physical_cluster * pages_per_cluster
        if physical_page_size == logical_page_size:
            return self.read_at(start_page * logical_page_size, pages_per_cluster * logical_page_size)
        chunks: list[bytes] = []
        raw = self.read_at(start_page * physical_page_size, pages_per_cluster * physical_page_size)
        for idx in range(pages_per_cluster):
            p_start = idx * physical_page_size
            p_data = raw[p_start : p_start + logical_page_size]
            if not p_data:
                break
            chunks.append(p_data)
        return b"".join(chunks)


def resolve_input_targets(
    files: list[str],
    devices: list[str],
    all_patterns: list[str],
) -> list[TargetSpec]:
    """Expand CLI input arguments into an ordered list of analysis targets.

    Preserves missing paths or unmatched wildcard patterns as TargetSpec entries
    with `error` populated so batch execution reports them and continues.
    """
    targets: list[TargetSpec] = []
    seen: set[tuple[str, str]] = set()
    known_exts = ECC_EXTENSIONS | NON_ECC_EXTENSIONS

    def _add(path: str, source_type: str, error: Optional[str] = None) -> None:
        key = (source_type, os.path.normpath(path) if not _is_windows_device_path(path) else path)
        if key not in seen or error is not None:
            seen.add(key)
            targets.append(TargetSpec(path=path, source_type=source_type, error=error))

    for dev in devices:
        _add(dev, "block_device")

    for file_path in files:
        _add(file_path, "file")

    for pattern in all_patterns:
        if os.path.isdir(pattern):
            entries = sorted(os.listdir(pattern))
            matched_files = [
                os.path.join(pattern, name)
                for name in entries
                if os.path.isfile(os.path.join(pattern, name))
                and Path(name).suffix.lower() in known_exts
            ]
            if not matched_files:
                # Fall back to all regular files in directory if no known extension found
                matched_files = [
                    os.path.join(pattern, name)
                    for name in entries
                    if os.path.isfile(os.path.join(pattern, name))
                ]
            if not matched_files:
                _add(pattern, "file", error=f"No image files found in directory: {pattern}")
            else:
                for m in matched_files:
                    _add(m, "file")
        else:
            matches = sorted(p for p in glob.glob(pattern) if os.path.isfile(p))
            if not matches:
                _add(pattern, "file", error=f"No files matched pattern: {pattern}")
            else:
                for m in matches:
                    _add(m, "file")

    return targets
