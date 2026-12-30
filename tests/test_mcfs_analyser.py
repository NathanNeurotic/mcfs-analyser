"""Comprehensive unit and integration tests for MCFS Analyser v1.0.

Uses only Python standard library modules. Builds synthetic PS2 MCFS images
(both ECC and non-ECC) in temporary directories to test normal parsing,
format detection, ECC verification, anomaly detection, batch CLI execution,
report generation, and strict read-only safety.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from mcfs import APP_TITLE
from mcfs.cli import main as cli_main
from mcfs.constants import (
    DEFAULT_CLUSTER_SIZE,
    DEFAULT_PAGE_SIZE,
    ECC_PAGE_SIZE,
    EMPTY_FILE_CLUSTER,
    FAT_ALLOCATED_BIT,
    FAT_BAD_CLUSTER,
    FAT_EOC,
    FAT_FREE,
    SUPERBLOCK_MAGIC,
)
from mcfs.ecc import calculate_ecc_128, calculate_page_ecc, classify_ecc_128
from mcfs.parser import analyse_source
from mcfs.report import render_json_report, render_text_report


# Independent PCSX2 parity-table ECC reference (from PCSX2 MemoryCardFile.cpp)
# used to cross-verify our ps2sdk/MCA xortable implementation.
def _pcsx2_reference_ecc_128(buf: bytes) -> bytes:
    col_parity = 0x77
    line0 = 0x7F
    line1 = 0x7F
    for i, b in enumerate(buf):
        parity = bin(b).count("1") & 1
        # Column parity bits (same Hamming masks as PCSX2 column_parity_mask)
        cp = 0
        if (bin(b & 0x55).count("1") & 1):
            cp |= 0x01
        if (bin(b & 0xAA).count("1") & 1):
            cp |= 0x10
        if (bin(b & 0x33).count("1") & 1):
            cp |= 0x02
        if (bin(b & 0xCC).count("1") & 1):
            cp |= 0x20
        if (bin(b & 0x0F).count("1") & 1):
            cp |= 0x04
        if (bin(b & 0xF0).count("1") & 1):
            cp |= 0x40
        col_parity ^= cp
        if parity:
            line0 ^= (~i) & 0xFF
            line1 ^= i
    return bytes((col_parity & 0x77, line0 & 0x7F, line1 & 0x7F))


def _pack_datetime(year: int, month: int, day: int, hour: int, minute: int, sec: int, resv: int = 0) -> bytes:
    return struct.pack("<BBBBBBH", resv, sec, minute, hour, day, month, year)


def _pack_dir_entry(
    mode: int,
    length: int,
    cluster: int,
    dir_entry: int,
    name: str | bytes,
    created: bytes | None = None,
    modified: bytes | None = None,
    attr: int = 0,
    unused_0x02: int = 0,
) -> bytes:
    buf = bytearray(512)
    struct.pack_into("<HHI", buf, 0x00, mode, unused_0x02, length)
    ts = _pack_datetime(2026, 6, 15, 12, 30, 45)
    buf[0x08:0x10] = created if created is not None else ts
    struct.pack_into("<II", buf, 0x10, cluster, dir_entry)
    buf[0x18:0x20] = modified if modified is not None else ts
    struct.pack_into("<I", buf, 0x20, attr)
    name_bytes = name.encode("ascii") if isinstance(name, str) else name
    buf[0x40 : 0x40 + min(len(name_bytes), 32)] = name_bytes[:32]
    return bytes(buf)


class SyntheticMcfsBuilder:
    """Helper to construct valid or intentionally corrupted PS2 MCFS images."""

    def __init__(self, size_mb: int = 8, ecc: bool = True, erase_byte: int = 0xFF) -> None:
        self.size_mb = size_mb
        self.ecc = ecc
        self.erase_byte = erase_byte
        self.page_size = 512
        self.pages_per_cluster = 2
        self.blocksize = 16
        self.cluster_size = 1024
        self.clusters_per_block = 8
        self.clusters_per_card = (size_mb * 1024 * 1024) // self.cluster_size
        self.total_pages = self.clusters_per_card * self.pages_per_cluster
        self.total_blocks = self.total_pages // self.blocksize

        self.fat_clusters_needed = (self.clusters_per_card * 4 + self.cluster_size - 1) // self.cluster_size
        self.ifc_clusters_needed = (self.fat_clusters_needed * 4 + self.cluster_size - 1) // self.cluster_size

        self.ifc_start = 8
        self.fat_start = self.ifc_start + self.ifc_clusters_needed
        self.alloc_offset = self.fat_start + self.fat_clusters_needed
        self.backup_block1 = self.total_blocks - 1
        self.backup_block2 = self.total_blocks - 2
        self.alloc_end = (self.backup_block2 * self.clusters_per_block) - self.alloc_offset

        self.logical = bytearray([erase_byte]) * (self.total_pages * self.page_size)
        self.written_pages: set[int] = set()
        self.fat_values: list[int] = [FAT_FREE] * self.alloc_end
        self.fat_values[0] = FAT_EOC  # Root directory cluster 0

        self.version = b"1.2.0.0\x00\x00\x00\x00\x00"
        self.magic = SUPERBLOCK_MAGIC
        self.bad_blocks = [-1] * 32
        self.rootdir_cluster = 0
        self.cardflags = 0x2B if ecc else 0x2A
        if erase_byte == 0x00:
            self.cardflags |= 0x10

        self._write_default_root()

    def _write_page_logical(self, page_idx: int, data: bytes) -> None:
        assert len(data) == 512
        off = page_idx * 512
        self.logical[off : off + 512] = data
        self.written_pages.add(page_idx)

    def write_cluster_logical(self, physical_cluster: int, data: bytes) -> None:
        assert len(data) == 1024
        p0 = physical_cluster * 2
        self._write_page_logical(p0, data[:512])
        self._write_page_logical(p0 + 1, data[512:1024])

    def write_data_cluster(self, rel_cluster: int, data: bytes) -> None:
        self.write_cluster_logical(self.alloc_offset + rel_cluster, data)

    def _write_default_root(self) -> None:
        dot = _pack_dir_entry(0x8427, 2, 0, 0, ".")
        dotdot = _pack_dir_entry(0xA426, 0, 0, 0, "..")
        self.write_data_cluster(0, dot + dotdot)

    def populate_sample_tree(self) -> None:
        """Populate root with a subdirectory, multi-cluster file, empty file, and deleted slot."""
        # Root directory: cluster 0 (slots 0,1) -> cluster 1 (slots 2,3) -> cluster 2 (slot 4)
        # Wait: let's keep root in 2 clusters (slots 0..3): '.', '..', 'BASLUS-20001' (dir), 'DELETED.BIN' (inactive)
        self.fat_values[0] = FAT_ALLOCATED_BIT | 1
        self.fat_values[1] = FAT_EOC

        # Subdir 'BASLUS-20001' at rel clusters 2 -> 3 (4 slots: '.', '..', 'SAVE.DAT', 'EMPTY.DAT')
        self.fat_values[2] = FAT_ALLOCATED_BIT | 3
        self.fat_values[3] = FAT_EOC

        # File 'SAVE.DAT' (2500 bytes -> 3 clusters: 4 -> 5 -> 6)
        self.fat_values[4] = FAT_ALLOCATED_BIT | 5
        self.fat_values[5] = FAT_ALLOCATED_BIT | 6
        self.fat_values[6] = FAT_EOC

        # Stale deleted link at rel cluster 7 (high bit cleared -> free_stale)
        self.fat_values[7] = 8

        root_dot = _pack_dir_entry(0x8427, 4, 0, 0, ".")
        root_dotdot = _pack_dir_entry(0xA426, 0, 0, 0, "..")
        sub_entry = _pack_dir_entry(0x8427, 4, 2, 0, "BASLUS-20001")
        deleted_entry = _pack_dir_entry(0x0417, 1024, 7, 0, "DELETED.BIN")  # EXISTS bit cleared

        self.write_data_cluster(0, root_dot + root_dotdot)
        self.write_data_cluster(1, sub_entry + deleted_entry)

        sub_dot = _pack_dir_entry(0x8427, 4, 0, 2, ".")  # parent cluster 0, parent slot 2
        sub_dotdot = _pack_dir_entry(0x8427, 0, 0, 0, "..")
        file_entry = _pack_dir_entry(0x8497, 2500, 4, 0, "SAVE.DAT")  # EXISTS|CREATED|CLOSED|FILE|RWX
        empty_entry = _pack_dir_entry(0x8497, 0, EMPTY_FILE_CLUSTER, 0, "EMPTY.DAT")

        self.write_data_cluster(2, sub_dot + sub_dotdot)
        self.write_data_cluster(3, file_entry + empty_entry)

        self.write_data_cluster(4, b"A" * 1024)
        self.write_data_cluster(5, b"B" * 1024)
        self.write_data_cluster(6, b"C" * 452 + b"\x00" * 572)

    def _finalize_metadata(self) -> None:
        # Build Superblock at Page 0
        sb = bytearray(512)
        sb[0x00:0x1C] = self.magic
        sb[0x1C:0x28] = self.version
        struct.pack_into(
            "<hHHHIIIIII",
            sb,
            0x28,
            self.page_size,
            self.pages_per_cluster,
            self.blocksize,
            0xFF00,
            self.clusters_per_card,
            self.alloc_offset,
            self.alloc_end,
            self.rootdir_cluster,
            self.backup_block1,
            self.backup_block2,
        )
        for i in range(self.ifc_clusters_needed):
            struct.pack_into("<I", sb, 0x50 + i * 4, self.ifc_start + i)
        for i, blk in enumerate(self.bad_blocks):
            struct.pack_into("<i", sb, 0xD0 + i * 4, blk)

        # Extended tail (0x150..0x17F)
        sb[0x150] = 2  # PS2
        sb[0x151] = self.cardflags
        struct.pack_into("<H", sb, 0x152, 0)
        struct.pack_into("<IIIiIIIIIi", sb, 0x154, 1024, 256, self.clusters_per_block, 1, 0, 0, 0, self.alloc_end, 0, -1)
        self._write_page_logical(0, bytes(sb))

        # Write IFC clusters
        for ifc_idx in range(self.ifc_clusters_needed):
            ifc_buf = bytearray(1024)
            for off in range(256):
                ind = ifc_idx * 256 + off
                val = (self.fat_start + ind) if ind < self.fat_clusters_needed else 0xFFFFFFFF
                struct.pack_into("<I", ifc_buf, off * 4, val)
            self.write_cluster_logical(self.ifc_start + ifc_idx, bytes(ifc_buf))

        # Write Direct FAT clusters
        for fat_idx in range(self.fat_clusters_needed):
            fat_buf = bytearray(1024)
            for off in range(256):
                rel = fat_idx * 256 + off
                val = self.fat_values[rel] if rel < len(self.fat_values) else FAT_FREE
                struct.pack_into("<I", fat_buf, off * 4, val)
            self.write_cluster_logical(self.fat_start + fat_idx, bytes(fat_buf))

    def build_bytes(self, pcsx2_spare_tail: bool = False) -> bytearray:
        self._finalize_metadata()
        if not self.ecc:
            return bytearray(self.logical)

        out = bytearray([self.erase_byte]) * (self.total_pages * ECC_PAGE_SIZE)
        tail = b"\xff\xff\xff\xff" if pcsx2_spare_tail else b"\x00\x00\x00\x00"
        for p in range(self.total_pages):
            src_off = p * 512
            dst_off = p * ECC_PAGE_SIZE
            page_data = bytes(self.logical[src_off : src_off + 512])
            out[dst_off : dst_off + 512] = page_data
            if p in self.written_pages:
                out[dst_off + 512 : dst_off + 524] = calculate_page_ecc(page_data)
                out[dst_off + 524 : dst_off + 528] = tail
        return out


class TestEccEngine(unittest.TestCase):
    def test_ecc_known_vectors_and_pcsx2_cross_check(self) -> None:
        self.assertEqual(calculate_ecc_128(b"\x00" * 128), b"\x77\x7f\x7f")
        self.assertEqual(calculate_ecc_128(b"\xff" * 128), b"\x77\x7f\x7f")

        # Cross-verify against independent PCSX2 parity calculation on varied data
        samples = [
            bytes(range(128)),
            bytes((i * 37 + 13) & 0xFF for i in range(128)),
            SUPERBLOCK_MAGIC + b"1.2.0.0" + bytes(128 - 35),
        ]
        for sample in samples:
            self.assertEqual(calculate_ecc_128(sample), _pcsx2_reference_ecc_128(sample))

    def test_single_bit_data_error_classification(self) -> None:
        base = bytes((i * 19 + 5) & 0xFF for i in range(128))
        ecc = calculate_ecc_128(base)
        self.assertEqual(classify_ecc_128(base, ecc).status, "valid")

        for byte_pos in (0, 17, 63, 127):
            for bit_pos in (0, 3, 7):
                corrupted = bytearray(base)
                corrupted[byte_pos] ^= 1 << bit_pos
                res = classify_ecc_128(bytes(corrupted), ecc)
                self.assertEqual(res.status, "single_bit_data_error")
                self.assertEqual(res.error_byte_offset, byte_pos)
                self.assertEqual(res.error_bit_index, bit_pos)

    def test_single_bit_ecc_and_multibit_uncorrectable(self) -> None:
        base = bytes((i * 7 + 1) & 0xFF for i in range(128))
        ecc = calculate_ecc_128(base)

        # Flip 1 bit in ECC parity byte 1
        bad_ecc = bytearray(ecc)
        bad_ecc[1] ^= 0x04
        self.assertEqual(classify_ecc_128(base, bytes(bad_ecc)).status, "single_bit_ecc_error")

        # Flip 2 bits in data -> uncorrectable
        two_bit = bytearray(base)
        two_bit[10] ^= 0x01
        two_bit[20] ^= 0x02
        self.assertEqual(classify_ecc_128(bytes(two_bit), ecc).status, "uncorrectable")


class TestMcfsAnalysis(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write_temp(self, name: str, data: bytes | bytearray) -> Path:
        p = self.tmp_path / name
        p.write_bytes(data)
        return p

    def test_valid_8mb_ecc_and_non_ecc_equivalence(self) -> None:
        b_ecc = SyntheticMcfsBuilder(size_mb=8, ecc=True)
        b_ecc.populate_sample_tree()
        ecc_path = self._write_temp("valid_8mb.ps2", b_ecc.build_bytes())

        b_raw = SyntheticMcfsBuilder(size_mb=8, ecc=False)
        b_raw.populate_sample_tree()
        raw_path = self._write_temp("valid_8mb.mcd", b_raw.build_bytes())

        res_ecc = analyse_source(str(ecc_path))
        res_raw = analyse_source(str(raw_path))

        self.assertEqual(res_ecc.status, "VALID")
        self.assertEqual(res_raw.status, "VALID")
        self.assertEqual(res_ecc.format_detection.effective_format, "ecc")
        self.assertEqual(res_raw.format_detection.effective_format, "non-ecc")
        self.assertEqual(res_ecc.geometry.physical_page_size, 528)
        self.assertEqual(res_raw.geometry.physical_page_size, 512)

        # ECC scan should report zero errors
        self.assertTrue(res_ecc.ecc.enabled)
        self.assertEqual(res_ecc.ecc.uncorrectable_pages, 0)
        self.assertEqual(res_ecc.ecc.single_bit_data_error_pages, 0)
        self.assertFalse(res_raw.ecc.enabled)

        # Logical structure counts must match across ECC and non-ECC
        self.assertEqual(len(res_ecc.all_directory_entries), len(res_raw.all_directory_entries))
        self.assertEqual(res_ecc.fat.space.allocated_clusters, 7)  # clusters 0..6
        self.assertEqual(res_raw.fat.space.allocated_clusters, 7)
        self.assertEqual(res_ecc.fat.space.free_stale_clusters, 1)  # cluster 7

        # Physical offsets must differ while logical offsets match
        ent_ecc = next(e for e in res_ecc.all_directory_entries if e.name == "SAVE.DAT")
        ent_raw = next(e for e in res_raw.all_directory_entries if e.name == "SAVE.DAT")
        self.assertEqual(ent_ecc.logical_offset, ent_raw.logical_offset)
        self.assertNotEqual(ent_ecc.physical_offset, ent_raw.physical_offset)
        self.assertEqual(ent_ecc.length, 2500)
        self.assertEqual([s.relative_cluster for s in ent_ecc.chain.steps], [4, 5, 6])

        # Verify text and JSON report rendering
        text = render_text_report(res_ecc)
        self.assertIn("MCFS Analyser v1.0", text)
        self.assertIn("Raw HEX: 00 02", text)  # pagesize 512 little-endian
        self.assertIn("SAVE.DAT", text)
        parsed_json = json.loads(render_json_report(res_ecc))
        self.assertEqual(parsed_json["status"], "VALID")

    def test_valid_16mb_non_ecc_and_pcsx2_spare_tail(self) -> None:
        b16 = SyntheticMcfsBuilder(size_mb=16, ecc=False)
        p16 = self._write_temp("card16.bin", b16.build_bytes())
        res16 = analyse_source(str(p16))
        self.assertEqual(res16.status, "VALID")
        self.assertEqual(res16.geometry.clusters_per_card, 16384)

        b_pcsx2 = SyntheticMcfsBuilder(size_mb=8, ecc=True)
        p_pcsx2 = self._write_temp("pcsx2_style.ps2", b_pcsx2.build_bytes(pcsx2_spare_tail=True))
        res_pcsx2 = analyse_source(str(p_pcsx2))
        self.assertEqual(res_pcsx2.status, "VALID")
        self.assertGreater(res_pcsx2.ecc.valid_with_erased_spare_tail_pages, 0)

    def test_extension_mismatch_and_manual_override(self) -> None:
        b_ecc = SyntheticMcfsBuilder(size_mb=8, ecc=True)
        p = self._write_temp("actually_ecc.bin", b_ecc.build_bytes())
        res = analyse_source(str(p))
        self.assertEqual(res.format_detection.effective_format, "ecc")
        self.assertEqual(res.status, "VALID WITH WARNINGS")
        self.assertTrue(any("suggests 'non-ecc'" in w for w in res.format_detection.warnings))

        # Manual override to non-ecc should be respected and warn
        res_override = analyse_source(str(p), manual_format="non-ecc")
        self.assertEqual(res_override.format_detection.effective_format, "non-ecc")
        self.assertEqual(res_override.format_detection.confidence, "override")

    def test_unformatted_truncated_and_ps1_images(self) -> None:
        # Unformatted 8 MB ECC image (divisible by both 512 and 528!)
        unfmt = self._write_temp("blank.ps2", b"\xff" * (16384 * 528))
        res_unfmt = analyse_source(str(unfmt))
        self.assertEqual(res_unfmt.status, "UNFORMATTED")
        self.assertEqual(res_unfmt.format_detection.effective_format, "ecc")

        # Truncated 256-byte image
        trunc_small = self._write_temp("tiny.bin", SUPERBLOCK_MAGIC + b"\x00" * 228)
        res_small = analyse_source(str(trunc_small))
        self.assertEqual(res_small.status, "INCONSISTENT / CORRUPTED")
        self.assertTrue(any(i.code == "IMAGE_TRUNCATED_HEADER" for i in res_small.issues))

        # Truncated 100 KB image declaring 8 MB
        b_full = SyntheticMcfsBuilder(size_mb=8, ecc=False)
        trunc_mid = self._write_temp("trunc100k.mcd", bytes(b_full.build_bytes()[: 100 * 512]))
        res_mid = analyse_source(str(trunc_mid))
        self.assertEqual(res_mid.status, "INCONSISTENT / CORRUPTED")
        self.assertTrue(any(i.code == "IMAGE_TRUNCATED" for i in res_mid.issues))

        # PS1 128 KiB card
        ps1_data = bytearray(0x20000)
        ps1_data[0:2] = b"MC"
        ps1_path = self._write_temp("ps1.mcd", ps1_data)
        res_ps1 = analyse_source(str(ps1_path))
        self.assertEqual(res_ps1.status, "UNSUPPORTED")

    def test_corrupted_fat_cycle_crosslink_orphan_backup_and_ecc(self) -> None:
        # 1. FAT cycle + orphaned cluster + unclosed file + length mismatch
        b = SyntheticMcfsBuilder(size_mb=8, ecc=True)
        b.fat_values[0] = FAT_ALLOCATED_BIT | 1
        b.fat_values[1] = FAT_EOC
        # File 1: cycle 2 -> 3 -> 2
        b.fat_values[2] = FAT_ALLOCATED_BIT | 3
        b.fat_values[3] = FAT_ALLOCATED_BIT | 2
        # File 2: cross-linked with cluster 3 (4 -> 3)
        b.fat_values[4] = FAT_ALLOCATED_BIT | 3
        # Orphaned allocated cluster 10
        b.fat_values[10] = FAT_EOC

        root_dot = _pack_dir_entry(0x8427, 4, 0, 0, ".")
        root_dotdot = _pack_dir_entry(0xA426, 0, 0, 0, "..")
        f1 = _pack_dir_entry(0x8417, 5000, 2, 0, "LOOP.DAT")  # missing CLOSED (0x80) + length > 2048
        f2 = _pack_dir_entry(0x8497, 500, 4, 0, "XLINK.DAT")
        b.write_data_cluster(0, root_dot + root_dotdot)
        b.write_data_cluster(1, f1 + f2)

        # Interrupted write in backup_block2 (both marker pages set)
        bk2_p0 = bytearray(512)
        struct.pack_into("<I", bk2_p0, 0, 0x80000005)
        bk2_p1 = bytearray(512)
        struct.pack_into("<I", bk2_p1, 0, 0x80000005)
        b._write_page_logical(b.backup_block2 * 16, bytes(bk2_p0))
        b._write_page_logical(b.backup_block2 * 16 + 1, bytes(bk2_p1))

        raw_img = b.build_bytes()

        # Inject a 1-bit data error in cluster 0 data page 0 (root dir) and a 2-bit error in page 1
        root_phys = (b.alloc_offset * 2) * ECC_PAGE_SIZE
        raw_img[root_phys + 0x70] ^= 0x01  # 1-bit flip in unused3 -> single_bit_data_error
        raw_img[root_phys + ECC_PAGE_SIZE + 0x70] ^= 0x03  # 2-bit flip -> uncorrectable

        corrupt_path = self._write_temp("corrupt.ps2", raw_img)
        res = analyse_source(str(corrupt_path))
        codes = {i.code for i in res.issues}

        self.assertEqual(res.status, "INCONSISTENT / CORRUPTED")
        self.assertIn("FILE_CHAIN_INVALID", codes)
        self.assertIn("CROSS_LINKED_CLUSTERS", codes)
        self.assertIn("ORPHANED_ALLOCATED_CLUSTERS", codes)
        self.assertIn("FILE_NOT_CLOSED", codes)
        self.assertIn("FILE_LENGTH_EXCEEDS_CHAIN", codes)
        self.assertIn("BACKUP_RECOVERY_PENDING", codes)
        self.assertIn("ECC_SINGLE_BIT_DATA_ERRORS", codes)
        self.assertIn("ECC_UNCORRECTABLE_PAGES", codes)

    def test_unsupported_v1_0_superblock(self) -> None:
        b = SyntheticMcfsBuilder(size_mb=8, ecc=False)
        b.version = b"1.0.0.0\x00\x00\x00\x00\x00"
        p = self._write_temp("v10.mcd", b.build_bytes())
        res = analyse_source(str(p))
        self.assertTrue(any(i.code == "UNSUPPORTED_MCFS_VERSION_1_0" for i in res.issues))

    def test_cli_batch_wildcard_reports_and_readonly_immutability(self) -> None:
        b1 = SyntheticMcfsBuilder(size_mb=8, ecc=False)
        b1.populate_sample_tree()
        p1 = self._write_temp("batch_one.mcd", b1.build_bytes())

        p2 = self._write_temp("batch_two.mcd", b"BAD_HEADER" * 10)

        h1_before = hashlib.sha256(p1.read_bytes()).hexdigest()
        h2_before = hashlib.sha256(p2.read_bytes()).hexdigest()

        out_dir = self.tmp_path / "reports"
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            rc = cli_main(
                [
                    "-a",
                    str(self.tmp_path / "batch_*.mcd"),
                    "-i",
                    str(out_dir) + os.sep,
                    "--report-format",
                    "both",
                ]
            )

        self.assertEqual(rc, 0)
        # Verify separate text and JSON reports were created for BOTH images
        self.assertTrue((out_dir / "batch_one.mcd_report.txt").is_file())
        self.assertTrue((out_dir / "batch_one.mcd_report.json").is_file())
        self.assertTrue((out_dir / "batch_two.mcd_report.txt").is_file())
        self.assertTrue((out_dir / "batch_two.mcd_report.json").is_file())

        j1 = json.loads((out_dir / "batch_one.mcd_report.json").read_text(encoding="utf-8"))
        j2 = json.loads((out_dir / "batch_two.mcd_report.json").read_text(encoding="utf-8"))
        self.assertEqual(j1["status"], "VALID")
        self.assertEqual(j2["status"], "INCONSISTENT / CORRUPTED")

        # Verify source files are byte-for-byte untouched
        self.assertEqual(hashlib.sha256(p1.read_bytes()).hexdigest(), h1_before)
        self.assertEqual(hashlib.sha256(p2.read_bytes()).hexdigest(), h2_before)

    def test_cli_missing_file_continues_batch(self) -> None:
        b1 = SyntheticMcfsBuilder(size_mb=8, ecc=False)
        p1 = self._write_temp("good.mcd", b1.build_bytes())
        missing = self.tmp_path / "does_not_exist.mcd"
        out_dir = self.tmp_path / "out_missing"

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
            rc = cli_main(["-f", str(missing), "-f", str(p1), "-i", str(out_dir) + os.sep])

        self.assertEqual(rc, 1)
        self.assertTrue((out_dir / "does_not_exist.mcd_report.txt").is_file())
        self.assertTrue((out_dir / "good.mcd_report.txt").is_file())

    def test_gui_helpers_and_cli_gui_flag(self) -> None:
        from mcfs import APP_AUTHOR, APP_AUTHOR_URL
        from mcfs.cli import build_argument_parser
        from mcfs.gui import build_entry_row, build_issue_rows, build_overview_text

        self.assertEqual(APP_AUTHOR, "Berion")
        self.assertEqual(APP_AUTHOR_URL, "https://www.psx-place.com/members/berion.1431/#about")

        parser = build_argument_parser()
        parsed = parser.parse_args(["--gui"])
        self.assertTrue(parsed.gui)

        b = SyntheticMcfsBuilder(size_mb=8, ecc=True)
        b.populate_sample_tree()
        img_path = self._write_temp("gui_helper.ps2", b.build_bytes())
        res = analyse_source(str(img_path))

        overview = build_overview_text(res)
        self.assertIn(APP_TITLE, overview)
        self.assertIn(APP_AUTHOR, overview)
        self.assertIn(APP_AUTHOR_URL, overview)
        self.assertIn("Strictly Read-Only", overview)
        self.assertIn("VALID", overview)

        text_rep = render_text_report(res)
        self.assertIn(APP_AUTHOR, text_rep)
        self.assertIn(APP_AUTHOR_URL, text_rep)

        json_rep = json.loads(render_json_report(res))
        self.assertEqual(json_rep["author"], APP_AUTHOR)
        self.assertEqual(json_rep["author_url"], APP_AUTHOR_URL)

        issue_rows = build_issue_rows(res)
        self.assertTrue(all(len(row) == 5 for row in issue_rows))

        save_ent = next(e for e in res.all_directory_entries if e.name == "SAVE.DAT")
        ent_row = build_entry_row(save_ent)
        self.assertEqual(ent_row[0], "File")
        self.assertIn("2,500", ent_row[1])


if __name__ == "__main__":
    unittest.main()
