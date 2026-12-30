"""Native Tkinter graphical user interface for MCFS Analyser v1.0.

Uses only the Python standard library (tkinter / ttk) and performs strictly
read-only analysis in a background worker thread so the UI stays responsive.
"""

from __future__ import annotations

import datetime
import os
import threading
from pathlib import Path
from typing import Optional

from . import APP_AUTHOR, APP_AUTHOR_URL, APP_TITLE
from .hex_format import format_offset, format_structure_section
from .input_source import TargetSpec, resolve_input_targets
from .models import AnalysisResult, DirectoryEntryData, DirectoryNode
from .parser import analyse_source
from .report import render_json_report, render_text_report, resolve_report_paths


FORMAT_CHOICES: tuple[tuple[str, Optional[str]], ...] = (
    ("Auto-detect (auto)", None),
    ("Force ECC - 528 B/page (ecc)", "ecc"),
    ("Force Non-ECC - 512 B/page (non-ecc)", "non-ecc"),
)


def build_overview_text(result: AnalysisResult) -> str:
    """Build a concise overview string for the GUI Overview tab (testable headless)."""
    lines: list[str] = [
        f"Application:   {APP_TITLE}",
        f"Author/Credit: {APP_AUTHOR} ({APP_AUTHOR_URL})",
        f"Source Path:   {result.source_path}",
        f"Source Type:   {result.source_type}",
        "Access Mode:   Strictly Read-Only",
        f"Status:        {result.status}",
        f"Timestamp:     {result.analysis_timestamp_utc}",
    ]
    if result.size_known and result.source_size is not None:
        lines.append(
            f"Source Size:   {result.source_size:,} bytes ({result.source_size / (1024 * 1024):.4f} MiB)"
        )
    else:
        lines.append("Source Size:   Unknown")

    if result.fatal_error:
        lines.append("")
        lines.append("FATAL ERROR:")
        lines.append(f"  {result.fatal_error}")
        return "\n".join(lines)

    fmt = result.format_detection
    if fmt is not None:
        lines.append("")
        lines.append("Format Detection:")
        lines.append(f"  Extension Hint:      {fmt.extension_hint or 'None'}")
        lines.append(f"  Detected Format:     {fmt.detected_format}")
        lines.append(f"  Effective Format:    {fmt.effective_format}")
        lines.append(f"  Confidence:          {fmt.confidence}")
        lines.append(
            f"  Page Layout:         {fmt.physical_page_size} physical bytes "
            f"({fmt.logical_page_size} logical + {fmt.spare_size} spare)"
        )
        for ev in fmt.evidence:
            lines.append(f"  - {ev}")

    g = result.geometry
    if g is not None:
        lines.append("")
        lines.append("Memory Card Geometry:")
        lines.append(f"  Cluster Size:        {g.cluster_size} bytes ({g.pages_per_cluster} pages/cluster)")
        lines.append(f"  Erase Block Size:    {g.pages_per_block} pages ({g.clusters_per_block} clusters/block)")
        lines.append(f"  Declared Capacity:   {g.clusters_per_card:,} clusters ({g.logical_card_size / (1024 * 1024):.2f} MiB)")
        lines.append(f"  Erase Polarity Byte: 0x{g.erase_byte:02X}")

    if result.fat and result.fat.space:
        sp = result.fat.space
        lines.append("")
        lines.append("Space Accounting:")
        lines.append(f"  Total Allocatable:   {sp.total_allocatable_clusters:,} clusters ({sp.total_allocatable_bytes:,} bytes)")
        lines.append(
            f"  Allocated:           {sp.allocated_clusters:,} clusters ({sp.allocated_bytes:,} bytes, {sp.utilization_percent:.2f}%)"
        )
        lines.append(
            f"  Free:                {sp.total_free_clusters:,} clusters ({sp.total_free_bytes:,} bytes; "
            f"clean={sp.free_clean_clusters:,}, stale={sp.free_stale_clusters:,})"
        )
        lines.append(f"  Bad Clusters:        {sp.bad_clusters:,}")

    if result.ecc is not None:
        lines.append("")
        lines.append("ECC / Spare Summary:")
        if not result.ecc.enabled:
            lines.append("  Non-ECC layout (no spare/ECC bytes present).")
        else:
            e = result.ecc
            lines.append(
                f"  Scanned={e.total_pages_scanned:,}, Erased={e.erased_pages:,}, "
                f"Valid={e.valid_pages:,}, 1-Bit Data={e.single_bit_data_error_pages:,}, "
                f"1-Bit Parity={e.single_bit_ecc_error_pages:,}, Uncorrectable={e.uncorrectable_pages:,}"
            )

    if result.backup_blocks is not None:
        bk = result.backup_blocks
        lines.append("")
        lines.append("Backup Blocks:")
        lines.append(
            f"  Block1={bk.backup_block1} ({bk.backup_block1_non_erased_pages}/{bk.backup_block1_total_pages} populated), "
            f"Block2={bk.backup_block2}, State={bk.state}"
        )

    if result.regions:
        lines.append("")
        lines.append("Card Regions:")
        for reg in result.regions:
            lines.append(
                f"  - {reg.name}: clusters {reg.start_cluster}..{reg.end_cluster}, "
                f"phys {format_offset(reg.physical_start_offset)}..{format_offset(reg.physical_end_offset)}, "
                f"log {format_offset(reg.logical_start_offset)}..{format_offset(reg.logical_end_offset)}"
            )

    errors = sum(1 for i in result.issues if i.severity == "ERROR")
    warnings = sum(1 for i in result.issues if i.severity == "WARNING")
    infos = sum(1 for i in result.issues if i.severity == "INFO")
    lines.append("")
    lines.append(f"Validation Summary: {errors} error(s), {warnings} warning(s), {infos} info note(s)")
    return "\n".join(lines)


def build_issue_rows(result: AnalysisResult) -> list[tuple[str, str, str, str, str]]:
    """Return sorted (severity, code, category, offset, message) rows for the GUI Issues tab."""
    order = {"ERROR": 0, "WARNING": 1, "INFO": 2}
    sorted_issues = sorted(result.issues, key=lambda i: (order.get(i.severity, 9), i.code))
    return [
        (
            iss.severity,
            iss.code,
            iss.category,
            format_offset(iss.offset) if iss.offset is not None else "-",
            iss.message,
        )
        for iss in sorted_issues
    ]


def build_entry_row(entry: DirectoryEntryData) -> tuple[str, str, str, str, str, str]:
    """Return (type, size, start_cluster, chain_len, modified, flags) for a DirectoryEntryData."""
    if not entry.exists:
        etype = "Inactive Slot"
    elif entry.is_dot_entry:
        etype = "Dot Entry"
    elif entry.is_dir:
        etype = "Directory"
    elif entry.is_file:
        etype = "File"
    else:
        etype = "Unknown"

    size_str = f"{entry.length} entries" if entry.is_dir else f"{entry.length:,} B"
    if entry.is_dot_entry:
        cl_str = f"{entry.cluster} (backref)"
    elif entry.cluster == 0xFFFFFFFF:
        cl_str = "EMPTY"
    else:
        cl_str = str(entry.cluster)

    chain_str = str(len(entry.chain.steps)) if entry.chain is not None else "-"
    mod_str = entry.modified.formatted()
    flags_str = ", ".join(entry.mode_flags) if entry.mode_flags else f"0x{entry.mode:04X}"
    return (etype, size_str, cl_str, chain_str, mod_str, flags_str)


class McfsAnalyserApp:
    """Tkinter desktop application for MCFS Analyser v1.0."""

    def __init__(self, root, initial_files: Optional[list[str]] = None) -> None:
        import tkinter as tk
        from tkinter import ttk

        self._tk = tk
        self._ttk = ttk
        self.root = root
        self.root.title(f"{APP_TITLE} - Read-Only Structural Analyser")
        self.root.geometry("1180x780")
        self.root.minsize(900, 600)

        self.targets: list[TargetSpec] = []
        self.results: list[AnalysisResult] = []
        self.selected_result_index: Optional[int] = None
        self._tree_entry_map: dict[str, DirectoryEntryData] = {}
        self._is_running = False
        self._last_search_pos = "1.0"

        self._build_ui()

        if initial_files:
            for path in initial_files:
                self._add_target(TargetSpec(path=path, source_type="file"))

    def _build_ui(self) -> None:
        tk = self._tk
        ttk = self._ttk

        # Top Read-Only Banner
        banner = ttk.Frame(self.root, padding=(10, 6))
        banner.pack(fill=tk.X)
        ttk.Label(
            banner,
            text=(
                f"{APP_TITLE}  |  Author & Credit: {APP_AUTHOR}  |  "
                "Strictly Read-Only: Source images and block devices are never modified or repaired."
            ),
            font=("TkDefaultFont", 9, "bold"),
        ).pack(side=tk.LEFT)
        ttk.Button(banner, text="About", command=self._on_about).pack(side=tk.RIGHT)

        # Input & Options Frame
        controls = ttk.LabelFrame(self.root, text="Input Sources & Options", padding=8)
        controls.pack(fill=tk.X, padx=10, pady=(0, 6))

        btn_row = ttk.Frame(controls)
        btn_row.pack(fill=tk.X, pady=(0, 6))

        self.btn_open_files = ttk.Button(btn_row, text="Open Image(s)...", command=self._on_open_files)
        self.btn_open_files.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_open_folder = ttk.Button(btn_row, text="Open Folder...", command=self._on_open_folder)
        self.btn_open_folder.pack(side=tk.LEFT, padx=(0, 12))

        ttk.Label(btn_row, text="Block Device:").pack(side=tk.LEFT, padx=(0, 4))
        self.device_var = tk.StringVar()
        self.device_entry = ttk.Entry(btn_row, textvariable=self.device_var, width=28)
        self.device_entry.pack(side=tk.LEFT, padx=(0, 4))
        self.btn_add_device = ttk.Button(btn_row, text="Add Device", command=self._on_add_device)
        self.btn_add_device.pack(side=tk.LEFT, padx=(0, 12))

        self.btn_remove = ttk.Button(btn_row, text="Remove Selected", command=self._on_remove_selected)
        self.btn_remove.pack(side=tk.RIGHT, padx=(6, 0))
        self.btn_clear = ttk.Button(btn_row, text="Clear All", command=self._on_clear_targets)
        self.btn_clear.pack(side=tk.RIGHT)

        # Queued targets listbox
        list_frame = ttk.Frame(controls)
        list_frame.pack(fill=tk.X, pady=(0, 6))
        self.target_listbox = tk.Listbox(list_frame, height=3, selectmode=tk.EXTENDED)
        target_scroll = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.target_listbox.yview)
        self.target_listbox.configure(yscrollcommand=target_scroll.set)
        self.target_listbox.pack(side=tk.LEFT, fill=tk.X, expand=True)
        target_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # Options & Action Row
        opt_row = ttk.Frame(controls)
        opt_row.pack(fill=tk.X)

        ttk.Label(opt_row, text="Format:").pack(side=tk.LEFT, padx=(0, 4))
        self.format_var = tk.StringVar(value=FORMAT_CHOICES[0][0])
        self.format_combo = ttk.Combobox(
            opt_row,
            textvariable=self.format_var,
            values=[label for label, _ in FORMAT_CHOICES],
            state="readonly",
            width=34,
        )
        self.format_combo.pack(side=tk.LEFT, padx=(0, 12))

        self.full_tables_var = tk.BooleanVar(value=False)
        self.full_tables_chk = ttk.Checkbutton(
            opt_row,
            text="Full IFC/FAT tables (all free slots)",
            variable=self.full_tables_var,
        )
        self.full_tables_chk.pack(side=tk.LEFT, padx=(0, 12))

        self.btn_analyse = ttk.Button(opt_row, text="Analyse", command=self._on_analyse)
        self.btn_analyse.pack(side=tk.LEFT, padx=(0, 12))

        self.btn_save_both = ttk.Button(
            opt_row, text="Save Both...", command=lambda: self._on_save_reports("both"), state=tk.DISABLED
        )
        self.btn_save_both.pack(side=tk.RIGHT, padx=(6, 0))
        self.btn_save_json = ttk.Button(
            opt_row, text="Save JSON Report...", command=lambda: self._on_save_reports("json"), state=tk.DISABLED
        )
        self.btn_save_json.pack(side=tk.RIGHT, padx=(6, 0))
        self.btn_save_text = ttk.Button(
            opt_row, text="Save Text Report...", command=lambda: self._on_save_reports("text"), state=tk.DISABLED
        )
        self.btn_save_text.pack(side=tk.RIGHT)

        # Main Split Workspace
        paned = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 6))

        # Left pane: analysed results list
        left_frame = ttk.LabelFrame(paned, text="Analysed Sources", padding=4)
        self.result_listbox = tk.Listbox(left_frame, width=30, exportselection=False)
        res_scroll = ttk.Scrollbar(left_frame, orient=tk.VERTICAL, command=self.result_listbox.yview)
        self.result_listbox.configure(yscrollcommand=res_scroll.set)
        self.result_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        res_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.result_listbox.bind("<<ListboxSelect>>", self._on_select_result)
        paned.add(left_frame, weight=1)

        # Right pane: tabbed notebook
        self.notebook = ttk.Notebook(paned)
        paned.add(self.notebook, weight=4)

        # Tab 1: Overview
        tab_overview = ttk.Frame(self.notebook, padding=6)
        self.overview_text = self._make_scrolled_text(tab_overview)
        self.notebook.add(tab_overview, text="Overview")

        # Tab 2: Directory Tree
        tab_dir = ttk.PanedWindow(self.notebook, orient=tk.VERTICAL)
        tree_container = ttk.Frame(tab_dir, padding=4)
        cols = ("type", "size", "cluster", "chain", "modified", "flags")
        self.dir_tree = ttk.Treeview(tree_container, columns=cols, show="tree headings")
        self.dir_tree.heading("#0", text="Name / Path")
        self.dir_tree.heading("type", text="Type")
        self.dir_tree.heading("size", text="Size")
        self.dir_tree.heading("cluster", text="Start Cluster")
        self.dir_tree.heading("chain", text="Chain")
        self.dir_tree.heading("modified", text="Modified")
        self.dir_tree.heading("flags", text="Mode Flags")
        self.dir_tree.column("#0", width=220)
        self.dir_tree.column("type", width=95)
        self.dir_tree.column("size", width=95)
        self.dir_tree.column("cluster", width=105)
        self.dir_tree.column("chain", width=55)
        self.dir_tree.column("modified", width=140)
        self.dir_tree.column("flags", width=200)
        tree_y = ttk.Scrollbar(tree_container, orient=tk.VERTICAL, command=self.dir_tree.yview)
        tree_x = ttk.Scrollbar(tree_container, orient=tk.HORIZONTAL, command=self.dir_tree.xview)
        self.dir_tree.configure(yscrollcommand=tree_y.set, xscrollcommand=tree_x.set)
        self.dir_tree.grid(row=0, column=0, sticky="nsew")
        tree_y.grid(row=0, column=1, sticky="ns")
        tree_x.grid(row=1, column=0, sticky="ew")
        tree_container.rowconfigure(0, weight=1)
        tree_container.columnconfigure(0, weight=1)
        self.dir_tree.bind("<<TreeviewSelect>>", self._on_select_tree_entry)
        tab_dir.add(tree_container, weight=2)

        entry_detail_frame = ttk.LabelFrame(tab_dir, text="Selected Entry Hex Breakdown", padding=4)
        self.entry_detail_text = self._make_scrolled_text(entry_detail_frame)
        tab_dir.add(entry_detail_frame, weight=2)
        self.notebook.add(tab_dir, text="Directory Tree")

        # Tab 3: Validation & Issues
        tab_issues = ttk.Frame(self.notebook, padding=6)
        icols = ("severity", "code", "category", "offset", "message")
        self.issues_tree = ttk.Treeview(tab_issues, columns=icols, show="headings")
        self.issues_tree.heading("severity", text="Severity")
        self.issues_tree.heading("code", text="Code")
        self.issues_tree.heading("category", text="Category")
        self.issues_tree.heading("offset", text="Offset")
        self.issues_tree.heading("message", text="Message")
        self.issues_tree.column("severity", width=80)
        self.issues_tree.column("code", width=210)
        self.issues_tree.column("category", width=140)
        self.issues_tree.column("offset", width=100)
        self.issues_tree.column("message", width=420)
        iss_y = ttk.Scrollbar(tab_issues, orient=tk.VERTICAL, command=self.issues_tree.yview)
        iss_x = ttk.Scrollbar(tab_issues, orient=tk.HORIZONTAL, command=self.issues_tree.xview)
        self.issues_tree.configure(yscrollcommand=iss_y.set, xscrollcommand=iss_x.set)
        self.issues_tree.grid(row=0, column=0, sticky="nsew")
        iss_y.grid(row=0, column=1, sticky="ns")
        iss_x.grid(row=1, column=0, sticky="ew")
        tab_issues.rowconfigure(0, weight=1)
        tab_issues.columnconfigure(0, weight=1)
        self.notebook.add(tab_issues, text="Validation & Issues")

        # Tab 4: Full Text Report (with inline search)
        tab_report = ttk.Frame(self.notebook, padding=6)
        search_bar = ttk.Frame(tab_report)
        search_bar.pack(fill=tk.X, pady=(0, 4))
        ttk.Label(search_bar, text="Find:").pack(side=tk.LEFT, padx=(0, 4))
        self.search_var = tk.StringVar()
        search_entry = ttk.Entry(search_bar, textvariable=self.search_var, width=32)
        search_entry.pack(side=tk.LEFT, padx=(0, 4))
        search_entry.bind("<Return>", lambda _e: self._on_find_next())
        ttk.Button(search_bar, text="Next", command=self._on_find_next).pack(side=tk.LEFT)
        self.report_text = self._make_scrolled_text(tab_report)
        self.notebook.add(tab_report, text="Full Text Report")

        # Tab 5: JSON Report
        tab_json = ttk.Frame(self.notebook, padding=6)
        self.json_text = self._make_scrolled_text(tab_json)
        self.notebook.add(tab_json, text="JSON Report")

        # Bottom Status Bar + Progress Bar
        status_bar = ttk.Frame(self.root, padding=(10, 4))
        status_bar.pack(fill=tk.X)
        self.status_var = tk.StringVar(value="Ready. Open one or more PS2 memory card images to begin.")
        ttk.Label(status_bar, textvariable=self.status_var).pack(side=tk.LEFT)
        self.progress = ttk.Progressbar(status_bar, mode="indeterminate", length=180)
        self.progress.pack(side=tk.RIGHT)

    def _make_scrolled_text(self, parent):
        tk = self._tk
        ttk = self._ttk
        frame = ttk.Frame(parent)
        frame.pack(fill=tk.BOTH, expand=True)
        txt = tk.Text(frame, wrap=tk.NONE, font=("Courier New", 9), state=tk.DISABLED)
        sy = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=txt.yview)
        sx = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=txt.xview)
        txt.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        txt.grid(row=0, column=0, sticky="nsew")
        sy.grid(row=0, column=1, sticky="ns")
        sx.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return txt

    def _set_text(self, widget, content: str) -> None:
        tk = self._tk
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.insert("1.0", content)
        widget.configure(state=tk.DISABLED)

    def _add_target(self, target: TargetSpec) -> None:
        for existing in self.targets:
            if existing.path == target.path and existing.source_type == target.source_type:
                return
        self.targets.append(target)
        prefix = "[DEVICE]" if target.source_type == "block_device" else "[FILE]"
        self.target_listbox.insert(self._tk.END, f"{prefix} {target.path}")
        self.status_var.set(f"{len(self.targets)} source(s) queued for analysis.")

    def _on_about(self) -> None:
        from tkinter import messagebox

        messagebox.showinfo(
            f"About {APP_TITLE}",
            f"{APP_TITLE}\n"
            "Strictly Read-Only PlayStation 2 Memory Card File System (MCFS) Structural Analyser\n\n"
            f"Author & Credit: {APP_AUTHOR}\n"
            f"Profile: {APP_AUTHOR_URL}",
        )

    def _on_open_files(self) -> None:
        from tkinter import filedialog

        paths = filedialog.askopenfilenames(
            title="Select PS2 Memory Card Image(s) (Read-Only)",
            filetypes=[
                ("PS2 Memory Card Images", "*.ps2 *.vm2 *.bin *.mcd *.mc2"),
                ("All Files", "*.*"),
            ],
        )
        for p in paths:
            self._add_target(TargetSpec(path=p, source_type="file"))

    def _on_open_folder(self) -> None:
        from tkinter import filedialog, messagebox

        folder = filedialog.askdirectory(title="Select Folder Containing Memory Card Images")
        if not folder:
            return
        resolved = resolve_input_targets(files=[], devices=[], all_patterns=[folder])
        added = 0
        for item in resolved:
            if item.error is None:
                self._add_target(item)
                added += 1
        if added == 0:
            messagebox.showinfo(APP_TITLE, f"No image files found in:\n{folder}")

    def _on_add_device(self) -> None:
        from tkinter import messagebox

        dev = self.device_var.get().strip()
        if not dev:
            messagebox.showwarning(APP_TITLE, "Enter a block device path (for example, /dev/loop0).")
            return
        self._add_target(TargetSpec(path=dev, source_type="block_device"))
        self.device_var.set("")

    def _on_remove_selected(self) -> None:
        indices = list(self.target_listbox.curselection())
        for idx in reversed(indices):
            self.target_listbox.delete(idx)
            del self.targets[idx]
        self.status_var.set(f"{len(self.targets)} source(s) queued for analysis.")

    def _on_clear_targets(self) -> None:
        self.targets.clear()
        self.target_listbox.delete(0, self._tk.END)
        self.status_var.set("Target list cleared.")

    def _selected_manual_format(self) -> Optional[str]:
        label = self.format_var.get()
        for choice_label, value in FORMAT_CHOICES:
            if choice_label == label:
                return value
        return None

    def _set_controls_enabled(self, enabled: bool) -> None:
        state = self._tk.NORMAL if enabled else self._tk.DISABLED
        for btn in (
            self.btn_open_files,
            self.btn_open_folder,
            self.btn_add_device,
            self.btn_remove,
            self.btn_clear,
            self.btn_analyse,
        ):
            btn.configure(state=state)
        export_state = self._tk.NORMAL if (enabled and bool(self.results)) else self._tk.DISABLED
        for btn in (self.btn_save_text, self.btn_save_json, self.btn_save_both):
            btn.configure(state=export_state)

    def _on_analyse(self) -> None:
        from tkinter import messagebox

        if self._is_running:
            return
        if not self.targets:
            messagebox.showinfo(APP_TITLE, "Please add at least one image file or block device first.")
            return

        self._is_running = True
        self._set_controls_enabled(False)
        self.progress.start(12)
        self.results.clear()
        self.result_listbox.delete(0, self._tk.END)
        self.selected_result_index = None

        targets_snapshot = list(self.targets)
        manual_fmt = self._selected_manual_format()
        full_tables = self.full_tables_var.get()

        def _worker() -> None:
            collected: list[AnalysisResult] = []
            for idx, target in enumerate(targets_snapshot, start=1):
                self.root.after(
                    0,
                    lambda i=idx, n=len(targets_snapshot), p=target.path: self.status_var.set(
                        f"Analysing ({i}/{n}): {os.path.basename(p) or p}..."
                    ),
                )
                try:
                    res = analyse_source(
                        source_path=target.path,
                        source_type=target.source_type,
                        manual_format=manual_fmt,
                        full_tables=full_tables,
                    )
                except Exception as exc:
                    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    res = AnalysisResult(
                        source_path=target.path,
                        source_type=target.source_type,
                        analysis_timestamp_utc=ts,
                        source_size=None,
                        size_known=False,
                        fatal_error=f"Unexpected analysis error: {exc}",
                        status="ERROR",
                    )
                collected.append(res)
            self.root.after(0, lambda: self._on_analysis_complete(collected))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_analysis_complete(self, collected: list[AnalysisResult]) -> None:
        self._is_running = False
        self.progress.stop()
        self.results = collected
        self.result_listbox.delete(0, self._tk.END)
        for res in self.results:
            label = os.path.basename(res.source_path) or res.source_path
            self.result_listbox.insert(self._tk.END, f"[{res.status}] {label}")
        self._set_controls_enabled(True)
        self.status_var.set(f"Analysis complete: {len(self.results)} source(s) processed (read-only).")
        if self.results:
            self.result_listbox.selection_set(0)
            self._display_result(0)

    def _on_select_result(self, _event=None) -> None:
        sel = self.result_listbox.curselection()
        if not sel:
            return
        self._display_result(int(sel[0]))

    def _populate_dir_tree(self, node: DirectoryNode, parent_iid: str = "") -> None:
        chain_len = len(node.chain.steps) if node.chain else 0
        node_iid = self.dir_tree.insert(
            parent_iid,
            self._tk.END,
            text=node.path,
            values=("Directory", f"{node.declared_length} entries", str(node.relative_cluster), str(chain_len), "-", "-"),
            open=(parent_iid == ""),
        )
        sub_map = {s.path: s for s in node.subdirectories}
        for ent in node.entries:
            row_vals = build_entry_row(ent)
            if ent.exists and ent.is_dir and not ent.is_dot_entry and ent.path in sub_map:
                # Attach entry metadata to the subdirectory node itself
                sub_iid = self.dir_tree.insert(
                    node_iid,
                    self._tk.END,
                    text=ent.name or ent.path,
                    values=row_vals,
                    open=False,
                )
                self._tree_entry_map[sub_iid] = ent
                sub_node = sub_map[ent.path]
                for child_ent in sub_node.entries:
                    if child_ent.exists and child_ent.is_dir and not child_ent.is_dot_entry and child_ent.path in {s.path for s in sub_node.subdirectories}:
                        self._populate_dir_tree(
                            next(s for s in sub_node.subdirectories if s.path == child_ent.path),
                            parent_iid=sub_iid,
                        )
                    else:
                        c_iid = self.dir_tree.insert(
                            sub_iid,
                            self._tk.END,
                            text=child_ent.name or f"<slot {child_ent.entry_index}>",
                            values=build_entry_row(child_ent),
                        )
                        self._tree_entry_map[c_iid] = child_ent
            else:
                iid = self.dir_tree.insert(
                    node_iid,
                    self._tk.END,
                    text=ent.name or f"<slot {ent.entry_index}>",
                    values=row_vals,
                )
                self._tree_entry_map[iid] = ent

    def _display_result(self, index: int) -> None:
        if index < 0 or index >= len(self.results):
            return
        self.selected_result_index = index
        res = self.results[index]
        full_tables = self.full_tables_var.get()

        # Overview tab
        self._set_text(self.overview_text, build_overview_text(res))

        # Directory Tree tab
        self.dir_tree.delete(*self.dir_tree.get_children())
        self._tree_entry_map.clear()
        self._set_text(self.entry_detail_text, "Select an entry in the directory tree to view its field-by-field hex breakdown.")
        if res.root_directory is not None:
            self._populate_dir_tree(res.root_directory)

        # Validation & Issues tab
        self.issues_tree.delete(*self.issues_tree.get_children())
        for row in build_issue_rows(res):
            self.issues_tree.insert("", self._tk.END, values=row)

        # Full Text & JSON tabs
        self._last_search_pos = "1.0"
        self._set_text(self.report_text, render_text_report(res, full_tables=full_tables))
        self._set_text(self.json_text, render_json_report(res, full_tables=full_tables))

    def _on_select_tree_entry(self, _event=None) -> None:
        sel = self.dir_tree.selection()
        if not sel:
            return
        ent = self._tree_entry_map.get(sel[0])
        if ent is not None and ent.structure is not None:
            self._set_text(self.entry_detail_text, format_structure_section(ent.structure))
        else:
            self._set_text(self.entry_detail_text, "No McFsEntry structure attached to this tree node.")

    def _on_find_next(self) -> None:
        query = self.search_var.get()
        if not query:
            return
        pos = self.report_text.search(query, self._last_search_pos, stopindex=self._tk.END, nocase=True)
        if not pos:
            pos = self.report_text.search(query, "1.0", stopindex=self._tk.END, nocase=True)
        if not pos:
            self.status_var.set(f"Text not found: '{query}'")
            return
        end_pos = f"{pos}+{len(query)}c"
        self.report_text.tag_remove("search_hit", "1.0", self._tk.END)
        self.report_text.tag_add("search_hit", pos, end_pos)
        self.report_text.tag_configure("search_hit", background="#FFE58F", foreground="#000000")
        self.report_text.see(pos)
        self._last_search_pos = end_pos

    def _on_save_reports(self, report_format: str) -> None:
        from tkinter import filedialog, messagebox

        if not self.results:
            return
        full_tables = self.full_tables_var.get()

        if len(self.results) == 1:
            res = self.results[0]
            default_ext = ".json" if report_format == "json" else ".txt"
            default_name = f"{Path(res.source_path).stem or 'mcfs'}_report{default_ext}"
            out_path = filedialog.asksaveasfilename(
                title="Save Analysis Report",
                initialfile=default_name,
                defaultextension=default_ext,
                filetypes=[("Text Report", "*.txt"), ("JSON Report", "*.json"), ("All Files", "*.*")],
            )
            if not out_path:
                return
            resolved = resolve_report_paths(out_path, [res.source_path], report_format)
        else:
            out_dir = filedialog.askdirectory(title="Select Folder to Save Separate Reports")
            if not out_dir:
                return
            resolved = resolve_report_paths(
                out_dir + os.sep,
                [r.source_path for r in self.results],
                report_format,
            )

        written: list[str] = []
        try:
            for res, (text_p, json_p) in zip(self.results, resolved):
                if text_p is not None:
                    text_p.parent.mkdir(parents=True, exist_ok=True)
                    text_p.write_text(render_text_report(res, full_tables=full_tables), encoding="utf-8")
                    written.append(str(text_p))
                if json_p is not None:
                    json_p.parent.mkdir(parents=True, exist_ok=True)
                    json_p.write_text(render_json_report(res, full_tables=full_tables), encoding="utf-8")
                    written.append(str(json_p))
        except OSError as exc:
            messagebox.showerror(APP_TITLE, f"Failed to write report:\n{exc}")
            return

        self.status_var.set(f"Saved {len(written)} report file(s).")
        messagebox.showinfo(APP_TITLE, f"Saved {len(written)} report file(s):\n\n" + "\n".join(written[:10]))


def launch_gui(initial_files: Optional[list[str]] = None) -> int:
    """Launch the native Tkinter desktop GUI for MCFS Analyser v1.0."""
    import tkinter as tk

    root = tk.Tk()
    McfsAnalyserApp(root, initial_files=initial_files)
    root.mainloop()
    return 0
