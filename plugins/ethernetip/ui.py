import json
import queue
import socket
import sys
import threading
import tkinter as tk
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText

if not getattr(sys, 'frozen', False):
    sys.path.append(str(Path(__file__).resolve().parents[2]))

from framework.release_info import about_text
from modules.discovery import Identity, validate_target
from modules.fuzz_tests import FUZZ_CASES, FuzzTestRunner
from modules.live_tests import DEFAULT_LIVE_CASES, LiveTestRunner, SelectedTestRunner, coverage_matrix
from modules.security import REVIEW_STATUSES, SURFACES, SecurityAssessment
from modules.write_tests import WRITE_CASES, WriteDenialRunner
from report_center import ReportCenter, open_path
from reports.report import ReportGenerator


STATUS_LABELS = {
    'observed': '[i] Observed',
    'unsupported': '[!] Unsupported',
    'access_denied': '[!] Access denied',
    'protocol_anomaly': '[!] Protocol anomaly',
    'device_unresponsive': '[!] Device unresponsive',
    'inconclusive': '[!] Inconclusive',
    'not_run': '[-] Not run',
}


def report_output_directory() -> Path:
    app_directory = (Path(sys.executable).resolve().parent if getattr(sys, 'frozen', False)
                     else Path(__file__).resolve().parents[2])
    return app_directory / 'reports' / 'ethernetip'


class AssessmentApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        root.title('EtherNet/IP | Security Assessment Workbench')
        root.geometry('1180x820')
        root.minsize(820, 650)
        root.configure(bg='#eef1f3')
        menu_bar = tk.Menu(root)
        help_menu = tk.Menu(menu_bar, tearoff=False)
        help_menu.add_command(label='About', command=self.show_about)
        menu_bar.add_cascade(label='Help', menu=help_menu)
        root.configure(menu=menu_bar)
        self.events = queue.Queue()
        self.busy = False
        self.live_run = None
        self.cancel_run = threading.Event()
        self.closing = False
        self.poll_id = None
        self.progress_cases: set[str] = set()
        self.finished_cases: set[str] = set()
        self.case_progress: dict[str, int] = {}
        self.case_status: dict[str, str] = {}
        root.protocol('WM_DELETE_WINDOW', self.close_window)
        root.bind('<Destroy>', self._on_destroy, add='+')
        self.assessment = SecurityAssessment()
        self.identities: list[Identity] = []
        self.mode = 'manual'
        self.outcome = 'No active probe performed.'
        self.observed_at = None
        self.completed_at = None
        self.request_description = None
        self.current_report_path: Path | None = None
        self.current_report_number: int | None = None
        self.report_is_current = False
        self.report_center: ReportCenter | None = None
        self.scope_target = None
        self.scope_operator = None
        self.scope_authorized = False
        self.selected = None
        self.target = tk.StringVar()
        self.operator = tk.StringVar()
        self.authorized = tk.BooleanVar()
        self.status = tk.StringVar(value='Ready | No network traffic sent')
        self.scope_text = tk.StringVar()
        self.review_status = tk.StringVar(value=REVIEW_STATUSES[0])
        self.progress_text = tk.StringVar(value='No tests running')
        self.progress_value = tk.IntVar(value=0)
        self.include_evidence = tk.BooleanVar(value=False)
        self._style()
        self._build()
        self._refresh_catalog()
        self.poll_id = self.root.after(100, self._poll)

    def show_about(self) -> None:
        messagebox.showinfo(
            'About EtherNet/IP',
            about_text('EtherNet/IP Security Assessment Workbench'),
            parent=self.root,
        )

    def _style(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use('clam')
        style.configure('.', font=('Segoe UI', 10), background='#eef1f3', foreground='#20282c')
        style.configure('Title.TLabel', font=('Segoe UI Semibold', 24), foreground='#146c59')
        style.configure('Subtitle.TLabel', foreground='#505d64')
        style.configure('Scope.TLabel', font=('Segoe UI Semibold', 10))
        style.configure('TButton', padding=(12, 7))
        style.configure('Toolbar.TButton', padding=(5, 7))
        for name, background, active in (
            ('Primary.TButton', '#075c73', '#03465a'),
            ('Stop.TButton', '#a62323', '#781919'),
        ):
            style.configure(name, background=background, foreground='white', padding=(8, 7))
            style.map(name, background=[('disabled', '#d2d7d9'), ('active', active)],
                      foreground=[('disabled', '#505d64'), ('!disabled', 'white')])
        style.configure('Treeview', background='white', fieldbackground='white', rowheight=29)
        style.configure('Treeview.Heading', font=('Segoe UI Semibold', 10), padding=6)
        style.map('Treeview', background=[('selected', '#d2e8e2')], foreground=[('selected', '#133c31')])

    def _build(self) -> None:
        shell = ttk.Frame(self.root, padding=12)
        shell.pack(fill='both', expand=True)
        ttk.Label(shell, text='EtherNet/IP', style='Title.TLabel').pack(anchor='w')
        ttk.Label(shell, text='Enter a target, check the connection, select tests, then click Run.',
                  style='Subtitle.TLabel').pack(anchor='w', pady=(0, 10))
        scope = ttk.LabelFrame(shell, text='1. Target and authorization', padding=(8, 5))
        scope.pack(fill='x', pady=(0, 5))
        scope.columnconfigure(1, weight=1)
        scope.columnconfigure(3, weight=3)
        ttk.Label(scope, text='Target IPv4').grid(row=0, column=0, sticky='w', padx=(0, 8))
        self.target_entry = ttk.Entry(scope, textvariable=self.target, width=18)
        self.target_entry.grid(row=0, column=1, sticky='ew', padx=(0, 16))
        ttk.Label(scope, text='Operator / scope reference').grid(row=0, column=2, padx=(0, 8))
        self.operator_entry = ttk.Entry(scope, textvariable=self.operator)
        self.operator_entry.grid(row=0, column=3, sticky='ew')
        self.auth_check = ttk.Checkbutton(scope, text='Authorized scope and maintenance window confirmed',
                                          variable=self.authorized)
        self.auth_check.grid(row=1, column=0, columnspan=4, sticky='w', pady=(5, 0))

        toolbar = ttk.Frame(shell)
        toolbar.pack(fill='x', pady=(0, 6))
        self.check_button = ttk.Button(toolbar, text='Check TCP 44818', command=self.start_connection_check)
        self.check_button.pack(side='left', padx=(0, 6))
        self.suite_button = ttk.Button(toolbar, text='Run', style='Primary.TButton', command=self.start_selected)
        self.suite_button.pack(side='left')
        self.stop_button = ttk.Button(toolbar, text='Stop', style='Stop.TButton', command=self.stop_suite, state='disabled')
        self.tools_button = ttk.Menubutton(toolbar, text='More tools')
        self.tools_button.pack(side='left')
        tools = tk.Menu(self.tools_button, tearoff=False)
        tools.add_command(label='Live write-denial checks - isolated bench only', command=self.start_write_suite)
        tools.add_command(label='Attack-surface reviews', command=self.show_surface)
        tools.add_separator()
        tools.add_command(label='Save current report again', command=self.save_current_report)
        self.tools_button.configure(menu=tools)
        self.open_report_button = ttk.Button(toolbar, text='Open current report', style='Toolbar.TButton',
                                             command=self.open_current_report, state='disabled')
        self.open_report_button.pack(side='right')
        # Stays available during a run because it only works with saved files.
        self.report_center_button = ttk.Button(toolbar, text='Report Center', style='Toolbar.TButton',
                                               command=self.show_report_center)
        self.report_center_button.pack(side='right', padx=(0, 6))
        self.evidence_check = ttk.Checkbutton(shell, text='Include packet evidence in report',
                                              variable=self.include_evidence)
        self.evidence_check.pack(anchor='e')

        ttk.Label(shell, textvariable=self.scope_text, style='Scope.TLabel', wraplength=760).pack(anchor='w')
        # Packed before the expanding panes so it is never pushed out of the window.
        self.status_label = ttk.Label(shell, textvariable=self.status, style='Subtitle.TLabel', wraplength=760)
        self.status_label.pack(side='bottom', anchor='w', pady=(6, 0))
        panes = ttk.Panedwindow(shell, orient='horizontal')
        panes.pack(fill='both', expand=True)
        self.live_tab = ttk.Frame(panes, padding=10)
        log_panel = ttk.Frame(panes, padding=10)
        panes.add(self.live_tab, weight=1)
        panes.add(log_panel, weight=1)
        self.live_tab.columnconfigure(0, weight=1)
        self.live_tab.rowconfigure(0, weight=1)
        runnable_tab = ttk.Frame(self.live_tab)
        runnable_tab.grid(row=0, column=0, sticky='nsew')
        runnable_tab.columnconfigure(0, weight=1)
        runnable_tab.rowconfigure(1, weight=1)
        live_heading = ttk.Frame(runnable_tab)
        live_heading.grid(row=0, column=0, sticky='ew', pady=(0, 8))
        ttk.Label(live_heading, text='2. Select tests', style='Scope.TLabel').pack(anchor='w')
        ttk.Label(live_heading, text='Baseline tests are selected. Fuzz tests require separate approval.',
                  style='Subtitle.TLabel', wraplength=350).pack(anchor='w')
        self.selection_panel = ttk.Frame(live_heading)
        self.selection_panel.pack(fill='x')
        select_actions = ttk.Frame(self.selection_panel)
        select_actions.pack(fill='x', pady=(4, 0))
        self.select_all_button = ttk.Button(select_actions, text='Select baseline', style='Toolbar.TButton',
                                            command=self.select_all_runnable)
        self.select_all_button.pack(side='left')
        self.clear_button = ttk.Button(select_actions, text='Clear selection', style='Toolbar.TButton',
                                       command=self.clear_selection)
        self.clear_button.pack(side='left', padx=(4, 0))
        self.live_tree = ttk.Treeview(runnable_tab, columns=('title', 'progress', 'status'), show='headings',
                                      height=9, selectmode='extended')
        self.live_tree.configure(show='tree headings', displaycolumns=('title', 'status'))
        self.live_tree.heading('#0', text='Select')
        self.live_tree.column('#0', width=70, minwidth=70, stretch=False, anchor='center')
        self.live_tree.heading('title', text='Test')
        self.live_tree.heading('progress', text='Run %')
        self.live_tree.heading('status', text='Status')
        self.live_tree.column('title', width=165, minwidth=100)
        self.live_tree.column('progress', width=65, minwidth=65, stretch=False, anchor='center')
        self.live_tree.column('status', width=105, minwidth=85, stretch=False)
        self.live_tree.grid(row=1, column=0, sticky='nsew')
        live_scroll = ttk.Scrollbar(runnable_tab, command=self.live_tree.yview)
        live_scroll.grid(row=1, column=1, sticky='ns')
        self.live_tree.configure(yscrollcommand=live_scroll.set)
        self.live_tree.tag_configure('observed', foreground='#075c96')
        self.live_tree.tag_configure('inconclusive', foreground='#805000')
        self.live_tree.tag_configure('protocol_anomaly', foreground='#a62323')
        self.live_tree.tag_configure('device_unresponsive', foreground='#a62323')
        self.live_tree.tag_configure('not_run', foreground='#505d64')
        self.live_tree.tag_configure('running', foreground='#075c73')
        self.live_tree.bind('<Button-1>', self._toggle_checkbox)
        self.live_tree.bind('<<TreeviewSelect>>', self._select_live_test)
        self._render_live()
        self.select_all_runnable()

        log_panel.columnconfigure(0, weight=1)
        log_panel.rowconfigure(3, weight=1)
        ttk.Label(log_panel, text='3. Progress and summary', style='Scope.TLabel').grid(
            row=0, column=0, sticky='w', pady=(0, 4))
        ttk.Label(log_panel, textvariable=self.progress_text, wraplength=360).grid(
            row=1, column=0, sticky='w', pady=(0, 4))
        self.progress_bar = ttk.Progressbar(log_panel, variable=self.progress_value, maximum=100,
                                            mode='determinate')
        self.progress_bar.grid(row=2, column=0, sticky='ew', pady=(0, 7))
        self.inventory = ScrolledText(log_panel, width=35, wrap='word', font=('Consolas', 10),
                                     relief='flat', padx=12, pady=12)
        self.inventory.grid(row=3, column=0, sticky='nsew')
        self.inventory.configure(state='disabled')

        self.surface_window = tk.Toplevel(self.root)
        self.surface_window.title('Attack surface')
        self.surface_window.geometry('900x650')
        self.surface_window.minsize(700, 500)
        self.surface_window.protocol('WM_DELETE_WINDOW', self.surface_window.withdraw)
        self.surface_window.withdraw()
        surface_tab = ttk.Frame(self.surface_window, padding=10)
        surface_tab.pack(fill='both', expand=True)
        surface_tab.columnconfigure(0, weight=1)
        surface_tab.rowconfigure(0, weight=3)
        self.catalog = ttk.Treeview(surface_tab, columns=('title', 'risk', 'review'), show='headings', height=7)
        for column, heading, width in (('title', 'Assessment area', 430), ('risk', 'Potential impact', 115),
                                       ('review', 'Review status', 150)):
            self.catalog.heading(column, text=heading)
            self.catalog.column(column, width=width, minwidth=90, stretch=column == 'title')
        self.catalog.grid(row=0, column=0, sticky='nsew')
        catalog_scroll = ttk.Scrollbar(surface_tab, command=self.catalog.yview)
        catalog_scroll.grid(row=0, column=1, sticky='ns')
        self.catalog.configure(yscrollcommand=catalog_scroll.set)
        self.catalog.bind('<<TreeviewSelect>>', self._select_surface)
        self.details = ScrolledText(surface_tab, height=7, wrap='word', font=('Segoe UI', 10),
                                    relief='flat', background='#f6f8f9', padx=10, pady=8)
        self.details.grid(row=1, column=0, columnspan=2, sticky='nsew', pady=8)
        self.details.configure(state='disabled')
        review_bar = ttk.Frame(surface_tab)
        review_bar.grid(row=2, column=0, columnspan=2, sticky='ew')
        ttk.Label(review_bar, text='Operator decision').pack(side='left', padx=(0, 8))
        self.review_combo = ttk.Combobox(review_bar, textvariable=self.review_status, values=REVIEW_STATUSES,
                                         state='readonly', width=20)
        self.review_combo.pack(side='left')
        self.save_button = ttk.Button(review_bar, text='Save review', command=self.save_review)
        self.save_button.pack(side='right')
        ttk.Label(surface_tab, text='Evidence / rationale').grid(row=3, column=0, sticky='w', pady=(8, 3))
        self.notes = ScrolledText(surface_tab, height=3, wrap='word', font=('Segoe UI', 10), relief='flat')
        self.notes.grid(row=4, column=0, columnspan=2, sticky='ew')
        self.controls = (self.target_entry, self.operator_entry, self.auth_check, self.tools_button,
                         self.check_button, self.open_report_button, self.save_button, self.suite_button,
                         self.select_all_button, self.clear_button, self.evidence_check)

    def show_report_center(self) -> None:
        if self.report_center is None:
            self.report_center = ReportCenter(self.root, lambda: report_output_directory(), self._report_deleted)
        self.report_center.show()

    def _report_deleted(self, path: Path) -> None:
        current = self.current_report_path
        if current is None or path not in (current, current.with_suffix('.evidence.json')):
            return
        # The in-memory assessment is no longer fully saved, so it is saved again before being replaced.
        self.report_is_current = False
        if path == current:
            self.current_report_path = None
            self.current_report_number = None
            self.open_report_button.configure(text='Open current report', state='disabled')

    def show_surface(self) -> None:
        self.surface_window.deiconify()
        self.surface_window.lift()

    def _toggle_checkbox(self, event) -> str | None:
        if self.busy or self.live_tree.identify_region(event.x, event.y) != 'tree':
            return None
        identifier = self.live_tree.identify_row(event.y)
        if not identifier:
            return None
        self.live_tree.focus(identifier)
        if identifier in self.live_tree.selection():
            self.live_tree.selection_remove(identifier)
        else:
            self.live_tree.selection_add(identifier)
        return 'break'

    def select_all_runnable(self) -> None:
        if not self.busy:
            self.live_tree.selection_set(DEFAULT_LIVE_CASES)
            self._select_live_test()

    def clear_selection(self) -> None:
        if not self.busy:
            self.live_tree.selection_remove(self.live_tree.selection())

    @staticmethod
    def _status_tag(status: str) -> str:
        if status in ('unsupported', 'access_denied'):
            return 'inconclusive'
        if status in ('Running', 'Awaiting classification'):
            return 'running'
        if status in ('observed', 'inconclusive', 'protocol_anomaly', 'device_unresponsive'):
            return status
        return 'not_run'

    def _render_live(self) -> None:
        results = {item['id']: item for item in self.live_run['test_results']} if self.live_run else {}
        write_view = (any(identifier.startswith('WRITE-') for identifier in self.progress_cases) or
                      bool(self.live_run and self.live_run['suite'] == 'bounded-identity-write-denial-v1'))
        scheduled = set()
        if self.live_run:
            scheduled = set(self.live_run.get('selected_cases') or results)
            scheduled.update(self.live_run.get('supporting_cases', []))
        for item in coverage_matrix():
            if item['coverage'] not in ('implemented_live_read_only', 'implemented_live_fuzz',
                                        'implemented_live_write_denial'):
                continue
            write_item = item['coverage'] == 'implemented_live_write_denial'
            if write_item and not write_view:
                if self.live_tree.exists(item['id']):
                    self.live_tree.detach(item['id'])
                continue
            result = results.get(item['id'])
            if result:
                status = result['status']
                percent = 100 if status != 'not_run' else (0 if item['id'] in scheduled else '--')
            elif item['id'] in self.progress_cases:
                status = self.case_status.get(item['id'], 'Pending')
                percent = self.case_progress.get(item['id'], 0)
            else:
                status = 'not_run'
                percent = '--'
            progress_label = f'{percent}%' if isinstance(percent, int) else '--'
            values = (f"{item['id']}  {item['area']}", progress_label,
                      STATUS_LABELS.get(status, status))
            tag = self._status_tag(status)
            if self.live_tree.exists(item['id']):
                self.live_tree.item(item['id'], values=values, tags=(tag,))
            else:
                self.live_tree.insert('', 'end', iid=item['id'], text='[ ]', values=values, tags=(tag,))
            self.live_tree.move(item['id'], '', 'end')
        self.live_tree.configure(displaycolumns=('title', 'progress', 'status')
                                 if self.progress_cases or self.live_run else ('title', 'status'))

    def _select_live_test(self, _event=None) -> None:
        selected = self.live_tree.selection()
        for identifier in self.live_tree.get_children():
            self.live_tree.item(identifier, text='[x]' if identifier in selected else '[ ]')

    @staticmethod
    def _set_text(widget: ScrolledText, text: str) -> None:
        widget.configure(state='normal')
        widget.delete('1.0', 'end')
        widget.insert('1.0', text)
        widget.configure(state='disabled')

    def _append_log(self, text: str) -> None:
        self.inventory.configure(state='normal')
        if self.inventory.get('1.0', 'end-1c'):
            self.inventory.insert('end', '\n\n')
        self.inventory.insert('end', text)
        self.inventory.see('end')
        self.inventory.configure(state='disabled')

    def _refresh_catalog(self) -> None:
        for entry in self.assessment.catalog():
            values = (f"{entry['identifier']}  {entry['title']}", entry['potential_impact'], entry['status'])
            if self.catalog.exists(entry['identifier']):
                self.catalog.item(entry['identifier'], values=values)
            else:
                self.catalog.insert('', 'end', iid=entry['identifier'], values=values)

    def _select_surface(self, _event=None) -> None:
        selection = self.catalog.selection()
        if not selection:
            return
        if selection[0] == self.selected:
            return
        if self.selected and self._has_unsaved_review():
            if not messagebox.askyesno('Unsaved review',
                                      'Discard the unsaved review and switch areas?', parent=self.root):
                self.catalog.selection_set(self.selected)
                return
        self.selected = selection[0]
        surface = next(item for item in SURFACES if item.identifier == self.selected)
        self._set_text(self.details, f'{surface.plane}\n{surface.method}\n\n'
                       f'Exposure: {surface.exposure}\n\nVerification: {surface.verification}\n\n'
                       f'Mitigation: {surface.mitigation}')
        review = self.assessment.reviews.get(self.selected, {'status': 'Not assessed', 'evidence': ''})
        self.review_status.set(review['status'])
        self.notes.delete('1.0', 'end')
        self.notes.insert('1.0', review['evidence'])

    def _has_unsaved_review(self) -> bool:
        if not self.selected:
            return False
        saved = self.assessment.reviews.get(self.selected, {'status': 'Not assessed', 'evidence': ''})
        return (self.review_status.get(), self.notes.get('1.0', 'end').strip()) != (saved['status'], saved['evidence'])

    def _read_scope(self) -> tuple[str, str]:
        target = validate_target(self.target.get())
        operator = self.operator.get().strip()
        if not operator:
            raise ValueError('Enter an operator name and scope/ticket reference.')
        return target, operator

    def _ensure_scope(self) -> None:
        target, operator = self._read_scope()
        if self.scope_target is None:
            self.scope_target, self.scope_operator = target, operator
            self.scope_text.set(f'MANUAL | {target} | {operator}')
        elif (target, operator) != (self.scope_target, self.scope_operator):
            raise ValueError('Scope changed. Start a new assessment before saving or exporting evidence.')

    def _confirm_replace(self) -> bool:
        if self.live_run or self.assessment.reviews or self.identities or self.notes.get('1.0', 'end').strip():
            if self._has_unsaved_review():
                messagebox.showwarning('Unsaved review', 'Save the current review before replacing this assessment.',
                                       parent=self.root)
                return False
            if not self.report_is_current and not self.save_current_report(use_recorded_scope=True):
                return False
            return messagebox.askyesno(
                'Replace assessment',
                'The current report is saved. Replace its evidence and reviews with a new assessment?',
                parent=self.root,
            )
        return True

    def _reset(self, target: str, operator: str, mode: str, outcome: str, authorized: bool = False) -> None:
        self.assessment = SecurityAssessment()
        self.identities = []
        self.live_run = None
        self.report_is_current = False
        self.current_report_path = None
        self.current_report_number = None
        self.open_report_button.configure(text='Open current report', state='disabled')
        self.progress_cases.clear()
        self.finished_cases.clear()
        self.case_progress.clear()
        self.case_status.clear()
        self._render_live()
        self.progress_value.set(0)
        self.progress_text.set('No tests running')
        self.scope_target, self.scope_operator = target, operator
        self.scope_authorized = authorized
        self.mode, self.outcome = mode, outcome
        self.observed_at = None
        self.completed_at = None
        self.request_description = None
        self.selected = None
        self.scope_text.set(f'{mode.upper()} | {target} | {operator}')
        self._set_text(self.inventory, f'{mode.upper()} | {target}\n{outcome}')
        self.notes.delete('1.0', 'end')
        self.review_status.set('Not assessed')
        self._refresh_catalog()
        self._select_surface()

    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        for control in self.controls:
            control.configure(state='disabled' if busy else 'normal')
        if not busy:
            self.stop_button.configure(state='disabled')
            self.stop_button.pack_forget()
            self.suite_button.pack(side='left', before=self.tools_button)
            self.open_report_button.configure(
                state='normal' if self.current_report_path is not None else 'disabled'
            )
        else:
            self.suite_button.pack_forget()
            self.stop_button.pack(side='left', padx=(0, 6), before=self.tools_button)

    def _begin_progress(self, case_ids: tuple[str, ...]) -> None:
        self.progress_cases = set(case_ids)
        self.finished_cases.clear()
        self.case_progress = {identifier: 0 for identifier in self.progress_cases}
        self.case_status = {identifier: 'Pending' for identifier in self.progress_cases}
        self.progress_value.set(0)
        self._set_progress_summary('Preparing')
        self._render_live()

    def _record_progress(self, message: str) -> None:
        identifier, separator, detail = message.partition(': ')
        if not separator or identifier not in self.progress_cases:
            return
        if detail.startswith('starting '):
            self.case_progress[identifier] = 50
            self.case_status[identifier] = 'Running'
            current = f'Running {identifier}'
        elif detail.startswith('request finished;'):
            self.case_progress[identifier] = 90
            self.case_status[identifier] = 'Awaiting classification'
            current = f'Classifying {identifier}'
        elif ' - ' in detail:
            status = detail.partition(' - ')[0]
            if status not in STATUS_LABELS:
                return
            self.case_status[identifier] = status
            if status != 'not_run':
                self.case_progress[identifier] = 100
                self.finished_cases.add(identifier)
            current = f'{identifier}: {status.replace("_", " ")}'
        else:
            return
        self._update_live_row_progress(identifier)
        self._set_progress_summary(current)

    def _set_progress_summary(self, current: str) -> None:
        total = len(self.progress_cases)
        finished = len(self.finished_cases)
        percent = int(finished * 100 / total) if total else 0
        self.progress_value.set(percent)
        self.progress_text.set(f'{percent}% | {finished} / {total} selected tests finished | {current}')

    def _update_live_row_progress(self, identifier: str) -> None:
        if not self.live_tree.exists(identifier):
            return
        values = list(self.live_tree.item(identifier, 'values'))
        if len(values) != 3:
            return
        values[1] = f"{self.case_progress.get(identifier, 0)}%"
        status = self.case_status.get(identifier, 'Pending')
        values[2] = STATUS_LABELS.get(status, status)
        self.live_tree.item(identifier, values=values, tags=(self._status_tag(status),))

    def start_selected(self) -> None:
        if self.busy:
            return
        selected = self.live_tree.selection()
        if not selected:
            messagebox.showinfo('Select a test', 'Select one or more executable tests from the list first.', parent=self.root)
            return
        matrix = {item['id']: item for item in coverage_matrix()}
        invalid = [identifier for identifier in selected
                   if matrix[identifier]['coverage'] not in ('implemented_live_read_only', 'implemented_live_fuzz')]
        if invalid:
            messagebox.showinfo('Tests not executable',
                                'Deselect coverage, manual-review or excluded rows before running: '
                                + ', '.join(invalid), parent=self.root)
            return
        kinds = {matrix[identifier]['coverage'] for identifier in selected}
        if len(kinds) == 2:
            self.start_mixed(selected)
        elif 'implemented_live_read_only' in kinds:
            self.start_suite(selected)
        else:
            self.start_fuzz(selected)

    def start_connection_check(self) -> None:
        if self.busy:
            return
        try:
            target, _ = self._read_scope()
            if not self.authorized.get():
                raise ValueError('Authorization is required before checking the connection.')
        except ValueError as exc:
            messagebox.showerror('Connection check blocked', str(exc), parent=self.root)
            return
        if not messagebox.askyesno(
            'Confirm connection check',
            f'Open one TCP connection to {target}:44818? This sends network traffic and can affect '
            'fragile devices. Confirm authorization and approved maintenance conditions.',
            parent=self.root,
        ):
            return
        self.cancel_run = threading.Event()
        self._set_busy(True)
        self.status.set(f'Checking TCP {target}:44818...')
        threading.Thread(target=self._connection_check_worker, args=(target,), daemon=True).start()

    def _connection_check_worker(self, target: str) -> None:
        try:
            with socket.create_connection((target, 44818), timeout=3.0):
                result = f'TCP {target}:44818 open | Connection succeeded; EtherNet/IP is not verified.'
        except ConnectionRefusedError:
            result = f'TCP {target}:44818 refused | The endpoint actively refused the connection.'
        except TimeoutError:
            result = (f'TCP {target}:44818 timed out | Inconclusive. For a direct connection, check the cable, '
                      'adapter IPv4 address/subnet, device IP and power. Firewall filtering is also possible.')
        except OSError as exc:
            result = f'TCP {target}:44818 connection error | {exc}'
        self.events.put(('connection_check', result))

    def start_suite(self, case_ids: tuple[str, ...] | None = None) -> None:
        if self.busy:
            return
        try:
            target, operator = self._read_scope()
            if not self.authorized.get():
                raise ValueError('Authorization attestation is required before live testing.')
        except ValueError as exc:
            messagebox.showerror('Live tests blocked', str(exc), parent=self.root)
            return
        selected_ids = case_ids or DEFAULT_LIVE_CASES
        transports = (['TCP'] if any(identifier != 'ENIP-06' for identifier in selected_ids) else [])
        if 'ENIP-06' in selected_ids:
            transports.append('UDP')
        transport_label = ' and '.join(transports)
        request_limit = 13 if len(transports) == 2 else 1 if transports == ['UDP'] else 12
        session_label = 'one session' if 'TCP' in transports else 'no session'
        description = (f'Run selected tests {", ".join(case_ids)}' if case_ids else 'Run the bounded baseline')
        limits = (f'Up to {request_limit} request{"s" if request_limit != 1 else ""}, '
                  f'{session_label}; no writes. ')
        if not messagebox.askyesno('Confirm live device tests',
                                  f'{description} against {target}:44818/{transport_label}?\n\n'
                                  f'{limits}'
                                  'UDP ListIdentity, if selected, sends one unicast request to this target only. '
                                  'Read-only traffic can still disrupt fragile devices. Confirm approved '
                                  'maintenance conditions and recovery arrangements. Current evidence is replaced.', parent=self.root):
            return
        if not self._confirm_replace():
            return
        self._reset(target, operator, 'live', f'{"Selected tests" if case_ids else "Live suite"} in progress.', authorized=True)
        self.request_description = ('Single-target UDP ListIdentity' if selected_ids == ('ENIP-06',) else
                                    'Bounded Identity/CIP baseline with UDP ListIdentity' if 'ENIP-06' in selected_ids else
                                    'Bounded Identity/CIP baseline')
        self._begin_progress(selected_ids)
        self.cancel_run = threading.Event()
        self.observed_at = datetime.now(timezone.utc).isoformat()
        self._set_busy(True)
        self.stop_button.configure(state='normal')
        self.status.set(f'{"Selected tests" if case_ids else "Live suite"} running | No automatic retries')
        threading.Thread(target=self._suite_worker, args=(target, operator, self.cancel_run, False, case_ids),
                         daemon=True).start()

    def start_fuzz(self, case_ids: tuple[str, ...] | None = None) -> None:
        if self.busy:
            return
        try:
            target, operator = self._read_scope()
            if not self.authorized.get():
                raise ValueError('Authorization attestation is required before fuzz testing.')
        except ValueError as exc:
            messagebox.showerror('Fuzz tests blocked', str(exc), parent=self.root)
            return
        if not messagebox.askyesno(
            'Confirm active fuzz testing',
            f'Send {"fuzz cases " + ", ".join(case_ids) if case_ids else "malformed and boundary CIP requests"} '
            f'to {target}:44818/TCP?\n\n'
            'Fuzzing can crash a device or affect the physical process. Confirm this exact test is authorized, '
            'the maintenance window and recovery plan are in place, and the target is on an isolated bench. '
            'Encapsulation and session-negative cases require explicit selection. '
            'Up to 30 requests including session setup, cleanup and device checks, '
            'at least 1 second apart; no retries. FUZ-05 to FUZ-08 each open a separate connection. '
            'Current evidence is replaced.',
            parent=self.root,
        ):
            return
        if not self._confirm_replace():
            return
        self._reset(target, operator, 'live', f'{"Selected fuzz tests" if case_ids else "Fuzz suite"} in progress.', authorized=True)
        self.request_description = 'Bounded CIP fuzz suite'
        self._begin_progress(case_ids if case_ids else tuple(identifier for identifier, _, _ in FUZZ_CASES))
        self.cancel_run = threading.Event()
        self.observed_at = datetime.now(timezone.utc).isoformat()
        self._set_busy(True)
        self.stop_button.configure(state='normal')
        self.status.set(f'{"Selected fuzz tests" if case_ids else "Fuzz suite"} running | No automatic retries')
        threading.Thread(target=self._suite_worker, args=(target, operator, self.cancel_run, True, case_ids),
                         daemon=True).start()

    def start_write_suite(self) -> None:
        if self.busy:
            return
        try:
            target, operator = self._read_scope()
            if not self.authorized.get():
                raise ValueError('Authorization is required before live write-denial testing.')
        except ValueError as exc:
            messagebox.showerror('Live write checks blocked', str(exc), parent=self.root)
            return
        if not messagebox.askyesno(
            'Authorize live writes on an isolated bench',
            f'Send live Set_Attribute_Single requests to {target}:44818/TCP?\n\n'
            'Confirm this is an isolated development unit, not connected to a process, machinery, '
            'process outputs, or production networks, and these exact write checks are authorized.\n\n'
            'Only Vendor ID, Device Type, and Product Code are tested, using the original value just read. '
            'Even same-value writes can have side effects. Up to 11 requests, one session, no retries. '
            'Unexpected acceptance or a changed read-back stops further checks. '
            'No resets, process writes, or automatic corrective writes are attempted.',
            parent=self.root,
        ):
            return
        if not self._confirm_replace():
            return
        self._reset(target, operator, 'live', 'Live write-denial checks in progress.', authorized=True)
        self.request_description = 'Bounded same-value Identity write-denial checks'
        self._begin_progress(tuple(identifier for identifier, _, _ in WRITE_CASES))
        self.cancel_run = threading.Event()
        self.observed_at = datetime.now(timezone.utc).isoformat()
        self._set_busy(True)
        self.stop_button.configure(state='normal')
        self.status.set('Live write-denial suite running | Isolated bench only; no retries')
        threading.Thread(target=self._suite_worker, args=(target, operator, self.cancel_run),
                         kwargs={'writes': True}, daemon=True).start()

    def start_mixed(self, case_ids: tuple[str, ...]) -> None:
        if self.busy:
            return
        try:
            target, operator = self._read_scope()
            if not self.authorized.get():
                raise ValueError('Authorization attestation is required before live testing.')
        except ValueError as exc:
            messagebox.showerror('Live tests blocked', str(exc), parent=self.root)
            return
        transports = (['TCP'] if any(identifier != 'ENIP-06' for identifier in case_ids) else [])
        if 'ENIP-06' in case_ids:
            transports.append('UDP')
        transport_label = ' and '.join(transports)
        request_limit = 43 if 'ENIP-06' in case_ids else 42
        if not messagebox.askyesno(
            'Confirm selected tests',
            f'Run {", ".join(case_ids)} against {target}:44818/{transport_label}?\n\n'
            'The read-only phase runs first, followed by fuzzing only if it completes without unexpected replies. '
            f'Up to {request_limit} requests and two sessions; no retries. '
            'UDP discovery, if selected, sends one unicast request to this target only. '
            'Current evidence is replaced.',
            parent=self.root,
        ):
            return
        if not messagebox.askyesno(
            'Confirm active fuzz testing',
            'The selection includes fuzz tests. Fuzzing can crash a device or affect the physical process. '
            'Confirm the selected fuzz tests are authorized, the target is on an isolated bench, '
            'and the maintenance window and recovery plan are in place.',
            parent=self.root,
        ):
            return
        if not self._confirm_replace():
            return
        self._reset(target, operator, 'live', 'Selected mixed tests in progress.', authorized=True)
        self.request_description = 'Bounded mixed baseline and fuzz selection'
        self._begin_progress(case_ids)
        self.cancel_run = threading.Event()
        self.observed_at = datetime.now(timezone.utc).isoformat()
        self._set_busy(True)
        self.stop_button.configure(state='normal')
        self.status.set('Selected mixed tests running | Read-only phase first; no automatic retries')
        threading.Thread(target=self._suite_worker, args=(target, operator, self.cancel_run, False, case_ids, True),
                         daemon=True).start()

    def stop_suite(self) -> None:
        self.cancel_run.set()
        self.stop_button.configure(state='disabled')
        self.status.set('Stop requested | Current request may finish; session cleanup is still attempted')
        self._append_log(self.status.get())

    def close_window(self) -> None:
        if self.busy:
            if not self.closing and messagebox.askyesno('Active request',
                                                       'Stop the active operation and close after cleanup? '
                                                       'Completed results are saved to a report; unsaved review notes are lost.', parent=self.root):
                self.closing = True
                self.stop_suite()
            return
        if self.live_run or self.assessment.reviews or self.identities or self._has_unsaved_review():
            if not messagebox.askyesno('Close assessment', ('Close the assessment? The current report is already saved.' if self.report_is_current
                                                              and not self._has_unsaved_review() else
                                                              'Close and discard changes not yet saved to a report?'), parent=self.root):
                return
        self.root.destroy()

    def _suite_worker(self, target: str, operator: str, cancel: threading.Event,
                      fuzz: bool = False, case_ids: tuple[str, ...] | None = None,
                      mixed: bool = False, writes: bool = False) -> None:
        try:
            progress = lambda message: self.events.put(('progress', message))
            if writes:
                run = WriteDenialRunner().run(target, operator, True, cancel, write_authorized=True,
                                              isolated_lab=True, progress=progress)
            elif mixed:
                if case_ids is None:
                    raise ValueError('Mixed runs require selected test IDs.')
                run = SelectedTestRunner().run(target, operator, True, case_ids, cancel,
                                               fuzz_authorized=True, progress=progress)
            elif fuzz:
                run = FuzzTestRunner().run(target, operator, True, cancel, fuzz_authorized=True,
                                           progress=progress, case_ids=case_ids)
            else:
                run = LiveTestRunner().run(target, operator, True, cancel, progress=progress, case_ids=case_ids)
            self.events.put(('suite', run))
        except Exception as exc:
            self.events.put(('operation_stopped', datetime.now(timezone.utc).isoformat()))
            self.events.put(('suite_error', str(exc)))

    def _cancel_poll(self) -> None:
        if self.poll_id is not None:
            self.root.after_cancel(self.poll_id)
            self.poll_id = None

    def _on_destroy(self, event) -> None:
        if event.widget is self.root:
            self._cancel_poll()

    def _poll(self) -> None:
        self._cancel_poll()
        while True:
            try:
                kind, result = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == 'progress':
                self._append_log(result)
                self._record_progress(result)
                continue
            if kind == 'operation_stopped':
                self.completed_at = result
                continue
            if kind == 'connection_check':
                self._set_busy(False)
                self.status.set(result)
                self._append_log(result)
                if self.closing:
                    self.root.destroy()
                    return
                continue
            self._set_busy(False)
            if kind == 'suite':
                self.live_run = result
                self.identities = [Identity(**item) for item in result['identities']]
                self.observed_at = result['started_at_utc']
                self.completed_at = result['completed_at_utc']
                self.outcome = f"Live suite {result['outcome']} | {result['stop_reason'] or 'Review per-test results; no automatic vulnerability verdict.'}"
                current = f"Run {result['outcome']}"
                if result['outcome'] == 'incomplete' and not result['exchanges']:
                    current = f"No requests sent | {result['stop_reason']}"
                self._set_progress_summary(current)
                self._render_live()
            else:
                self.outcome = f'Suite failed; inconclusive: {result}'
                self.progress_text.set(f'{len(self.finished_cases)} / {len(self.progress_cases)} selected tests finished | Run failed')
            self.status.set(self.outcome)
            self._refresh_catalog()
            self._render_inventory()
            if self.scope_target is not None:
                self.report_is_current = False
                self.save_current_report(use_recorded_scope=True, automatic=True)
            if self.closing:
                self.root.destroy()
                return
        self.poll_id = self.root.after(100, self._poll)

    def _render_inventory(self) -> None:
        lines = [f'{self.mode.upper()} | {self.scope_target}', self.outcome, '']
        for index, identity in enumerate(self.identities, 1):
            lines.append(f'Identity item {index}')
            for name, value in asdict(identity).items():
                lines.append(f'  {name.replace("_", " "):20} {value!s}')
            lines.append('')
        for observation in self.assessment.observations(self.identities):
            lines.extend([observation['classification'], observation['summary'], observation['limits'], ''])
        if not self.identities:
            lines.append('No identity evidence. This does not establish that the target is secure.')
        self._append_log('\n'.join(lines))

    def save_review(self) -> None:
        if self.busy:
            return
        if not self.selected:
            messagebox.showinfo('Select an area', 'Select an assessment area first.', parent=self.root)
            return
        try:
            self._ensure_scope()
            self.assessment.record_review(self.selected, self.review_status.get(), self.notes.get('1.0', 'end'))
        except ValueError as exc:
            messagebox.showerror('Review not saved', str(exc), parent=self.root)
            return
        self._refresh_catalog()
        self.report_is_current = False
        self.status.set(f'{self.selected} review saved | Operator-supplied decision')
        self.save_current_report()

    def build_report(self) -> dict:
        self._ensure_scope()
        target, operator = self._read_scope()
        return ReportGenerator().build(target, operator, self.scope_authorized,
                                       self.mode, self.outcome, self.identities, self.assessment, self.observed_at,
                                       live_run=self.live_run, completed_at=self.completed_at,
                                       request_description=self.request_description)

    def _next_report_path(self, name: str | None = None) -> tuple[Path, int]:
        directory = report_output_directory()
        directory.mkdir(parents=True, exist_ok=True)
        name = name or f'ethernet-ip-{self.mode}-{self.scope_target}'
        number = 1
        while True:
            suffix = '' if number == 1 else f'_{number}'
            path = directory / f'{name}{suffix}.pdf'
            if not path.exists() and not path.with_suffix('.evidence.json').exists():
                return path, number
            number += 1

    def save_current_report(self, *, use_recorded_scope: bool = False, automatic: bool = False) -> bool:
        if self.busy:
            return False
        unsaved_review = self._has_unsaved_review()
        if unsaved_review and not automatic:
            messagebox.showwarning('Unsaved review', 'Save the current review before generating the report.',
                                   parent=self.root)
            return False
        try:
            if use_recorded_scope and self.scope_target is not None and self.scope_operator is not None:
                report = ReportGenerator().build(
                    self.scope_target, self.scope_operator, self.scope_authorized,
                    self.mode, self.outcome, self.identities, self.assessment, self.observed_at,
                    live_run=self.live_run, completed_at=self.completed_at,
                    request_description=self.request_description)
            else:
                report = self.build_report()
        except ValueError as exc:
            messagebox.showerror('Report not saved', str(exc), parent=self.root)
            return False
        created = []
        try:
            path, number = self._next_report_path()
            created.append(path)
            ReportGenerator().save(str(path), report, include_packet_evidence=self.include_evidence.get())
            run = report['live_test_run']
            if run and run['exchanges']:
                evidence_path = path.with_suffix('.evidence.json')
                with evidence_path.open('x', encoding='utf-8', newline='') as stream:
                    created.append(evidence_path)
                    stream.write(json.dumps(run['exchanges'], sort_keys=True))
        except (OSError, ValueError) as exc:
            for incomplete in created:
                try:
                    incomplete.unlink(missing_ok=True)
                except OSError as error:
                    self._append_log(f'Cannot remove incomplete report {incomplete}: {error}')
            messagebox.showerror('Report save failed', str(exc), parent=self.root)
            return False
        self.current_report_path = path
        self.current_report_number = number
        self.report_is_current = True
        self.open_report_button.configure(text=f'Open current report (#{number})', state='normal')
        self.status.set(f'Report #{number} saved | {path}')
        if unsaved_review:
            self._append_log('Report saved without the unsaved review notes. Save the review, then save the report again.')
        return True

    def open_current_report(self) -> bool:
        return self._open_report(self.current_report_path)

    def _open_report(self, path: Path | None) -> bool:
        if path is None or not path.is_file():
            messagebox.showinfo('No current report', 'Generate a report by completing an assessment first.',
                                parent=self.root)
            return False
        try:
            open_path(path)
        except OSError as exc:
            messagebox.showerror('Could not open report', str(exc), parent=self.root)
            return False
        return True


def launch() -> None:
    root = tk.Tk()
    AssessmentApp(root)
    root.mainloop()