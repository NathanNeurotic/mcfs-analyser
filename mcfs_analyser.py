#!/usr/bin/env python3
"""Dual-mode entry point for MCFS Analyser v1.0.

- Started with no arguments (for example, double-clicking the executable):
  launches the native Tkinter graphical interface.
- Started with command-line arguments: runs the CLI directly.
"""

from __future__ import annotations

import sys

from mcfs.cli import main as cli_main


def _attach_windows_parent_console() -> None:
    """Attach to parent console when a windowed Windows executable is run from a shell."""
    if sys.platform != "win32":
        return
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        import ctypes

        if ctypes.windll.kernel32.AttachConsole(-1):
            if sys.stdout is None:
                sys.stdout = open("CONOUT$", "w", encoding="utf-8", buffering=1)
            if sys.stderr is None:
                sys.stderr = open("CONOUT$", "w", encoding="utf-8", buffering=1)
    except OSError:
        pass


def entrypoint() -> int:
    if len(sys.argv) <= 1:
        try:
            from mcfs.gui import launch_gui

            return launch_gui()
        except Exception as exc:
            _attach_windows_parent_console()
            print(
                f"GUI unavailable in this environment ({exc}). Pass CLI flags or --help.",
                file=sys.stderr,
            )
            return cli_main(["--help"])

    _attach_windows_parent_console()
    return cli_main(sys.argv[1:])


if __name__ == "__main__":
    sys.exit(entrypoint())
