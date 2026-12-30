"""Command-line interface for MCFS Analyser v1.0."""

from __future__ import annotations

import argparse
import datetime
import sys
from pathlib import Path
from typing import Optional

from . import APP_TITLE
from .input_source import resolve_input_targets
from .models import AnalysisResult
from .parser import analyse_source
from .report import render_json_report, render_text_report, resolve_report_paths


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcfs_analyser.py",
        description=(
            f"{APP_TITLE} - Strictly read-only structural and logical analyser "
            "for PlayStation 2 Memory Card File System (MCFS) images and block devices."
        ),
    )
    parser.add_argument(
        "-d",
        "--device",
        action="append",
        default=[],
        metavar="DEVICE",
        help='Analyse a specified block device (read-only). Example: "/dev/loop0"',
    )
    parser.add_argument(
        "-f",
        "--file",
        action="append",
        default=[],
        metavar="FILE",
        help='Analyse a single memory card image (read-only). Example: "/home/user/test.bin"',
    )
    parser.add_argument(
        "-a",
        "--all",
        action="append",
        default=[],
        metavar="PATH",
        help='Analyse all matching image files; supports wildcard patterns. Example: "/home/user/*.mcd"',
    )
    parser.add_argument(
        "-i",
        "--info",
        dest="report",
        default=None,
        metavar="REPORT",
        help="Specify the output report path. Generates a separate report for every analysed image or device.",
    )
    parser.add_argument(
        "--format",
        dest="manual_format",
        choices=("auto", "ecc", "non-ecc"),
        default="auto",
        help="Manual layout override when automatic ECC/non-ECC detection is ambiguous (default: auto).",
    )
    parser.add_argument(
        "--report-format",
        choices=("text", "json", "both"),
        default="text",
        help="Report output format: text, json, or both (default: text).",
    )
    parser.add_argument(
        "--full-tables",
        action="store_true",
        help="Include every unused/free IFC and FAT entry in detailed structure output.",
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="Launch the graphical user interface (default when started with no arguments).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=APP_TITLE,
    )
    return parser


def _write_report_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_argument_parser()
    args = parser.parse_args(argv)

    if args.gui:
        try:
            from .gui import launch_gui

            return launch_gui(initial_files=args.file or None)
        except Exception as exc:
            print(f"Error: Unable to start graphical interface: {exc}", file=sys.stderr)
            return 1

    if not args.file and not args.device and not args.all:
        parser.print_help(sys.stderr)
        return 2

    targets = resolve_input_targets(
        files=args.file,
        devices=args.device,
        all_patterns=args.all,
    )
    if not targets:
        print("Error: No input targets resolved.", file=sys.stderr)
        return 1

    manual_fmt: Optional[str] = None if args.manual_format == "auto" else args.manual_format

    report_targets: list[tuple[Optional[Path], Optional[Path]]] = []
    if args.report:
        report_targets = resolve_report_paths(
            report_arg=args.report,
            source_paths=[t.path for t in targets],
            report_format=args.report_format,
        )

    had_error = False

    for idx, target in enumerate(targets):
        try:
            if target.error is not None:
                ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                result = AnalysisResult(
                    source_path=target.path,
                    source_type=target.source_type,
                    analysis_timestamp_utc=ts,
                    source_size=None,
                    size_known=False,
                    fatal_error=target.error,
                    status="ERROR",
                )
            else:
                result = analyse_source(
                    source_path=target.path,
                    source_type=target.source_type,
                    manual_format=manual_fmt,
                    full_tables=args.full_tables,
                )
        except Exception as exc:  # Defensive catch so batch processing always continues
            ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            result = AnalysisResult(
                source_path=target.path,
                source_type=target.source_type,
                analysis_timestamp_utc=ts,
                source_size=None,
                size_known=False,
                fatal_error=f"Unexpected analysis error: {exc}",
                status="ERROR",
            )

        if result.fatal_error is not None:
            had_error = True

        text_content = (
            render_text_report(result, full_tables=args.full_tables)
            if args.report_format in ("text", "both")
            else None
        )
        json_content = (
            render_json_report(result, full_tables=args.full_tables)
            if args.report_format in ("json", "both")
            else None
        )

        if args.report:
            text_path, json_path = report_targets[idx]
            try:
                written: list[str] = []
                if text_path is not None and text_content is not None:
                    _write_report_file(text_path, text_content)
                    written.append(str(text_path))
                if json_path is not None and json_content is not None:
                    _write_report_file(json_path, json_content)
                    written.append(str(json_path))
                print(
                    f"[{result.status}] {target.path} -> {', '.join(written)}",
                    file=sys.stdout,
                )
            except OSError as exc:
                had_error = True
                print(
                    f"[ERROR] Failed to write report for {target.path}: {exc}",
                    file=sys.stderr,
                )
        else:
            if text_content is not None:
                sys.stdout.write(text_content)
            if json_content is not None:
                sys.stdout.write(json_content)

    return 1 if had_error else 0
