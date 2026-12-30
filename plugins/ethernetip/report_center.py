"""Browse, open and delete the reports that the desktop application has saved."""

import os
import re
import tkinter as tk
import webbrowser
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk

from reports.pdf import RESULT_COLORS, read_report_metadata

ALL_TYPES, ALL_RESULTS = 'All types', 'All results'
EVIDENCE_SUFFIX = '.evidence.json'
RESULTS = ('PASS', 'FAIL', 'INCONCLUSIVE', 'INCOMPLETE', 'CANCELLED', 'COMPLETED')
UNKNOWN = ('-', '-', '-')
COLUMNS = (('name', 'File name', 270), ('type', 'Type', 80), ('result', 'Result', 115), ('tests', 'Tests', 170),
           ('target', 'Target', 110), ('modified', 'Modified', 145), ('size', 'Size (KB)', 80))
REFRESH_MS = 1000


def open_path(path: Path) -> None:
    opener = getattr(os, 'startfile', None)
    if opener is not None:
        opener(str(path))
    elif not webbrowser.open(path.as_uri()):
        raise OSError('No application is available to open this item.')


def report_kind(name: str) -> tuple[str, str] | None:
    """Return (type, shared stem) for a report file, or None for anything else."""
    lowered = name.casefold()
    if lowered.endswith(EVIDENCE_SUFFIX):
        return 'Evidence', name[:-len(EVIDENCE_SUFFIX)]
    if lowered.endswith('.pdf'):
        return 'PDF', name[:-len('.pdf')]
    return None


class ReportCenter:
    def __init__(self, root: tk.Misc, directory: Callable[[], Path], on_delete: Callable[[Path], None]) -> None:
        self.directory = directory
        self.on_delete = on_delete
        self.window = tk.Toplevel(root)
        self.window.withdraw()
        self.window.title('EtherNet/IP Report Center')
        self.window.geometry('1050x560')
        self.window.minsize(760, 380)
        self.window.protocol('WM_DELETE_WINDOW', self.hide)
        self.window.bind('<Destroy>', self._on_destroy, add='+')
        self._timer = None
        self._snapshot = None
        self._metadata = {}
        self._rows: list[tuple] = []

        panel = ttk.Frame(self.window, padding=10)
        panel.pack(fill='both', expand=True)
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(1, weight=1)
        self.search, self.type_filter, self.result_filter = (
            tk.StringVar(root), tk.StringVar(root, ALL_TYPES), tk.StringVar(root, ALL_RESULTS))
        filters = ttk.Frame(panel)
        filters.grid(row=0, column=0, columnspan=2, sticky='ew', pady=(0, 8))
        ttk.Label(filters, text='Search').pack(side='left', padx=(0, 6))
        ttk.Entry(filters, textvariable=self.search).pack(side='left', fill='x', expand=True, padx=(0, 8))
        for variable, values in ((self.type_filter, (ALL_TYPES, 'PDF', 'Evidence')),
                                 (self.result_filter, (ALL_RESULTS, *RESULTS, 'Other'))):
            ttk.Combobox(filters, textvariable=variable, values=values, state='readonly', width=15).pack(
                side='left', padx=(0, 6))
        for variable in (self.search, self.type_filter, self.result_filter):
            variable.trace_add('write', lambda *_: self.apply_filters())

        self.table = ttk.Treeview(panel, columns=[column[0] for column in COLUMNS], show='headings',
                                  selectmode='browse')
        for name, heading, width in COLUMNS:
            self.table.heading(name, text=heading)
            self.table.column(name, width=width, minwidth=60, stretch=name in ('name', 'tests'))
        self.table.grid(row=1, column=0, sticky='nsew')
        scroll = ttk.Scrollbar(panel, command=self.table.yview)
        scroll.grid(row=1, column=1, sticky='ns')
        self.table.configure(yscrollcommand=scroll.set)
        for tag, color in (('PASS', RESULT_COLORS['PASS']), ('FAIL', RESULT_COLORS['FAIL']),
                           ('INCONCLUSIVE', RESULT_COLORS['INCONCLUSIVE']), ('INCOMPLETE', RESULT_COLORS['INCONCLUSIVE'])):
            self.table.tag_configure(tag, foreground=f'#{color.hexval()[2:]}')
        self.table.bind('<<TreeviewSelect>>', lambda _event: self._update_buttons())
        self.table.bind('<Double-1>', self._double_click)

        self.count_text = tk.StringVar(root)
        ttk.Label(panel, textvariable=self.count_text, style='Subtitle.TLabel').grid(row=2, column=0, sticky='w', pady=6)
        buttons = ttk.Frame(panel)
        buttons.grid(row=3, column=0, columnspan=2, sticky='ew')
        self.open_button = ttk.Button(buttons, text='Open report', style='Primary.TButton', command=self.open_selected)
        self.folder_button = ttk.Button(buttons, text='Open folder', command=self.open_folder)
        self.refresh_button = ttk.Button(buttons, text='Refresh', command=self.refresh)
        self.delete_button = ttk.Button(buttons, text='Delete', style='Stop.TButton', command=self.delete_selected)
        for button in (self.open_button, self.folder_button, self.refresh_button):
            button.pack(side='left', padx=(0, 6))
        self.delete_button.pack(side='right')
        self._update_buttons()

    def show(self) -> None:
        self.window.deiconify()
        self.window.lift()
        self._cancel_timer()
        self._tick()

    def hide(self) -> None:
        self._cancel_timer()
        self.window.withdraw()

    def _on_destroy(self, event) -> None:
        if event.widget is self.window:
            self._cancel_timer()

    def _cancel_timer(self) -> None:
        if self._timer is not None:
            self.window.after_cancel(self._timer)
            self._timer = None

    def _tick(self) -> None:
        self._timer = None
        if self.refresh():
            self._timer = self.window.after(REFRESH_MS, self._tick)

    def refresh(self) -> bool:
        """Reload the list. Returns False when the folder cannot be read, which stops automatic refresh."""
        directory = self.directory()
        files = []
        try:
            directory.mkdir(parents=True, exist_ok=True)
            with os.scandir(directory) as entries:
                for entry in entries:
                    kind = report_kind(entry.name)
                    try:
                        if kind is None or not entry.is_file(follow_symlinks=False):
                            continue
                        stat = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    files.append((entry.name, *kind, stat.st_mtime_ns, stat.st_size))
        except OSError as exc:
            self._cancel_timer()
            messagebox.showerror('Report Center', f'Cannot load reports: {exc}', parent=self.window)
            return False
        # PDF reports first, then evidence files; newest first within each group.
        files.sort(key=lambda item: (item[1] != 'PDF', -item[3], item[0].casefold()))
        if files == self._snapshot:
            return True
        self._snapshot = files
        previous, self._metadata = self._metadata, {}
        by_stem = {}
        for name, kind, stem, modified, size in files:
            if kind == 'PDF':
                key = (directory, name, modified, size)
                self._metadata[key] = previous.get(key) or self._read_metadata(directory / name)
                by_stem[stem] = self._metadata[key]
        self._rows = [(name, kind, *by_stem.get(stem, UNKNOWN),
                       datetime.fromtimestamp(modified / 1_000_000_000).strftime('%Y-%m-%d %H:%M:%S'),
                       f'{size / 1024:.1f}') for name, kind, stem, modified, size in files]
        self.apply_filters()
        return True

    @staticmethod
    def _read_metadata(path: Path) -> tuple[str, str, str]:
        metadata = read_report_metadata(path)
        if metadata:
            return metadata
        # Reports saved by earlier versions carry no result, but their name includes the target.
        match = re.match(r'ethernet-ip-\w+-(\d+\.\d+\.\d+\.\d+)(?:_\d+)?\.pdf$', path.name, re.IGNORECASE)
        return ('-', '-', match[1] if match else '-')

    def apply_filters(self) -> None:
        words = self.search.get().casefold().split()
        kind, result = self.type_filter.get(), self.result_filter.get()
        selected = self.table.selection()
        self.table.delete(*self.table.get_children())
        for row in self._rows:
            searchable = ' '.join((row[0], row[3], row[4])).casefold()
            if (all(word in searchable for word in words) and kind in (ALL_TYPES, row[1])
                    and (result in (ALL_RESULTS, row[2]) or (result == 'Other' and row[2] not in RESULTS))):
                self.table.insert('', 'end', iid=row[0], values=row, tags=(row[2],) if row[2] in RESULTS else ())
        # A hidden report is never left selected: Open and Delete act on the selection.
        self.table.selection_set([name for name in selected if self.table.exists(name)])
        shown, total = len(self.table.get_children()), len(self._rows)
        if not total:
            self.count_text.set('No reports yet. Reports appear here after a test finishes.')
        elif not shown:
            self.count_text.set(f'No matches among {total} files. Clear the search or filters.')
        else:
            self.count_text.set(f'Showing {shown} of {total} files')
        self._update_buttons()

    def _update_buttons(self) -> None:
        state = 'normal' if self.table.selection() else 'disabled'
        self.open_button.configure(state=state)
        self.delete_button.configure(state=state)

    def selected_path(self) -> Path | None:
        selection = self.table.selection()
        return self.directory() / selection[0] if selection else None

    def _double_click(self, event) -> None:
        if self.table.identify_row(event.y):
            self.open_selected()

    def open_selected(self) -> None:
        path = self.selected_path()
        if path is None:
            return
        try:
            if not path.is_file():
                raise FileNotFoundError(f'Report no longer exists: {path.name}')
            open_path(path)
        except OSError as exc:
            messagebox.showerror('Report Center', f'Cannot open report: {exc}', parent=self.window)

    def open_folder(self) -> None:
        try:
            open_path(self.directory())
        except OSError as exc:
            messagebox.showerror('Report Center', f'Cannot open report folder: {exc}', parent=self.window)

    def delete_selected(self) -> None:
        path = self.selected_path()
        if path is None:
            return
        try:
            before = path.stat(follow_symlinks=False)
            if not messagebox.askyesno('Delete report?', f'Permanently delete {path.name}?\n\nOnly this file is deleted. '
                                       'This cannot be undone.', default='no', icon='warning', parent=self.window):
                return
            after = path.stat(follow_symlinks=False)
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                    after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
                raise OSError('The report changed while the confirmation was open; select it again.')
            path.unlink()
        except OSError as exc:
            messagebox.showerror('Report Center', f'Cannot delete report: {exc}', parent=self.window)
        else:
            self.on_delete(path)
        self.refresh()
