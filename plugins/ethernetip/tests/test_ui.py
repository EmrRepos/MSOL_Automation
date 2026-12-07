import hashlib
import json
import os
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from ui import AssessmentApp


class UITests(unittest.TestCase):
    def setUp(self):
        self.report_directory = tempfile.TemporaryDirectory()
        self.report_directory_patch = patch(
            'ui.report_output_directory', return_value=Path(self.report_directory.name)
        )
        self.report_directory_patch.start()
        self.addCleanup(self.report_directory_patch.stop)
        self.addCleanup(self.report_directory.cleanup)
        self.root = tk.Tk()
        self.root.withdraw()
        self.app = AssessmentApp(self.root)

    def tearDown(self):
        self.root.destroy()

    def test_help_about_displays_release_information(self):
        from framework.release_info import RELEASE_VERSION

        menu_bar = self.root.nametowidget(self.root.cget('menu'))
        self.assertEqual(menu_bar.entrycget(0, 'label'), 'Help')
        help_menu = self.root.nametowidget(menu_bar.entrycget(0, 'menu'))
        with patch('ui.messagebox.showinfo') as dialog:
            help_menu.invoke(0)
        text = dialog.call_args.args[1]
        self.assertIn(f'v{RELEASE_VERSION}', text)
        self.assertIn('EtherNet/IP', text)
        self.assertIn('project author: Kishor Rankhamb', text)
        self.assertIn('EmrRepo', text)
        self.assertIs(dialog.call_args.kwargs['parent'], self.root)

    def test_live_write_suite_has_separate_confirmation_and_saves_report(self):
        from test_write_tests import WriteSocket

        self.app.operator.set('Isolated lab / ticket')
        self.app.authorized.set(True)
        with patch('ui.messagebox.askyesno', return_value=False), patch('ui.threading.Thread') as thread:
            self.app.start_write_suite()
        thread.assert_not_called()
        with patch('ui.messagebox.askyesno', return_value=True) as confirm, patch('ui.threading.Thread') as thread:
            self.app.start_write_suite()
        self.assertIn('isolated development unit', confirm.call_args.args[1])
        self.assertTrue(thread.call_args.kwargs['kwargs']['writes'])
        self.assertIn('WRITE-01', self.app.live_tree.get_children())
        self.assertIn('CIP-01', self.app.live_tree.get_children())
        with patch('core.connection.socket.create_connection', return_value=WriteSocket()), \
                patch('threading.Event.wait', return_value=False):
            self.app._suite_worker(*thread.call_args.kwargs['args'], **thread.call_args.kwargs['kwargs'])
        self.app._poll()
        self.assertEqual(self.app.live_tree.item('WRITE-01', 'values')[2], '[i] Observed')
        self.assertTrue(self.app.current_report_path.is_file())
        self.assertEqual(self.app.live_run['suite'], 'bounded-identity-write-denial-v1')

    def test_offline_write_simulation_preserves_current_device_assessment(self):
        self.app.load_sample()
        original_report = self.app.current_report_path
        identities = list(self.app.identities)
        with patch('socket.socket') as socket, patch('socket.create_connection') as connect:
            self.app.run_offline_write_simulation()
        socket.assert_not_called()
        connect.assert_not_called()
        self.assertEqual(self.app.current_report_path, original_report)
        self.assertEqual(self.app.identities, identities)
        self.assertEqual(self.app.mode, 'sample')
        self.assertTrue(self.app.write_simulation_report.is_file())
        self.assertIn('restoration_failed', self.app.write_simulation_log.get('1.0', 'end'))
        self.app.run_offline_write_simulation()
        self.assertEqual(self.app.write_simulation_report.name, 'ethernet-ip-write-simulation_2.pdf')

    def test_default_screen_selects_baseline_and_shows_fuzz_unselected(self):
        self.root.deiconify()
        self.root.update()
        self.assertTrue(self.app.selection_panel.winfo_ismapped())
        self.assertFalse(self.app.stop_button.winfo_ismapped())
        self.assertIn('FUZ-01', self.app.live_tree.get_children())
        self.assertNotIn('FUZ-01', self.app.live_tree.selection())
        self.assertIn('CIP-01', self.app.live_tree.selection())
        self.assertEqual(self.app.live_tree.cget('displaycolumns'), ('title', 'status'))
        self.assertFalse(hasattr(self.app, 'advanced_details'))
        self.assertFalse(hasattr(self.app, 'live_details'))
        menu = self.app.root.nametowidget(self.app.tools_button.cget('menu'))
        labels = [menu.entrycget(index, 'label') for index in range(menu.index('end') + 1)
                  if menu.type(index) == 'command']
        for removed in ('Load sample', 'Write-test simulator', 'Workbook', 'Coverage', 'New assessment',
                        'Load optional read-access', 'Clear read-access', 'CIP Security evidence'):
            self.assertFalse(any(removed.lower() in label.lower() for label in labels))
        self.assertEqual(self.app.suite_button.cget('text'), 'Run')

    def test_selected_negative_case_requires_confirmation_and_saves_evidence(self):
        from test_protocol import SimulatedSocket

        self.app.operator.set('Isolated lab / ticket')
        self.app.authorized.set(True)
        self.assertIn('FUZ-08', self.app.live_tree.get_children())
        self.assertNotIn('FUZ-08', self.app.live_tree.selection())
        self.app.live_tree.selection_set('FUZ-08')
        with patch('ui.messagebox.askyesno', return_value=True) as confirm, \
                patch('ui.threading.Thread') as thread:
            self.app.start_selected()
        self.assertIn('FUZ-08', confirm.call_args.args[1])
        self.assertIn('isolated bench', confirm.call_args.args[1])
        with patch('core.connection.socket.create_connection', return_value=SimulatedSocket()), \
                patch('threading.Event.wait', return_value=False):
            self.app._suite_worker(*thread.call_args.kwargs['args'])
        self.app._poll()
        self.assertTrue(self.app.current_report_path.is_file())
        self.assertTrue(self.app.current_report_path.with_suffix('.evidence.json').is_file())
        result = next(item for item in self.app.live_run['test_results'] if item['id'] == 'FUZ-08')
        self.assertEqual(result['status'], 'observed')

    def test_sample_review_and_report_without_network(self):
        with patch('modules.discovery.socket.create_connection') as connect:
            self.app.load_sample()
            self.app.catalog.selection_set('EIP-01')
            self.app._select_surface()
            self.app.review_status.set('Needs review')
            self.app.notes.insert('1.0', 'Synthetic review evidence')
            self.app.save_review()
            report = self.app.build_report()
            connect.assert_not_called()
        self.assertEqual(report['scope']['mode'], 'sample')
        self.assertFalse(report['scope']['authorization_attested'])
        self.assertEqual(report['attack_surface_reviews'][0]['status'], 'Needs review')

    def test_export_defaults_to_ethernetip_folder_and_allows_custom_path(self):
        self.app.load_sample()
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            try:
                os.chdir(directory)
                custom_path = Path(directory) / 'custom.json'
                with patch('ui.filedialog.asksaveasfilename', return_value=str(custom_path)) as dialog:
                    self.app.export_report()
                self.assertEqual(Path(dialog.call_args.kwargs['initialdir']), Path(directory) / 'reports' / 'ethernetip')
                self.assertTrue((Path(directory) / 'reports' / 'ethernetip').is_dir())
                self.assertTrue(custom_path.is_file())
            finally:
                os.chdir(previous)

    def test_export_reports_default_directory_creation_failure(self):
        self.app.load_sample()
        with patch('ui.Path.mkdir', side_effect=PermissionError('denied')), \
             patch('ui.messagebox.showerror') as error, \
             patch('ui.filedialog.asksaveasfilename') as dialog:
            self.app.export_report()
        error.assert_called_once()
        self.assertIn('denied', error.call_args.args[1])
        dialog.assert_not_called()

    def test_changed_scope_cannot_relabel_evidence(self):
        self.app.load_sample()
        self.app.target.set('192.0.2.11')
        with self.assertRaisesRegex(ValueError, 'Scope changed'):
            self.app.build_report()

    def test_unauthorized_probe_never_opens_socket(self):
        self.app.operator.set('Tester / lab ticket')
        with patch('ui.messagebox.showerror') as error, patch('modules.discovery.socket.create_connection') as connect:
            self.app.start_probe()
            error.assert_called_once()
            connect.assert_not_called()

    def test_connection_check_requires_authorization_and_confirmation(self):
        self.app.operator.set('Lab / ticket')
        with patch('ui.messagebox.showerror'), patch('ui.threading.Thread') as thread:
            self.app.start_connection_check()
            thread.assert_not_called()
        self.app.authorized.set(True)
        with patch('ui.messagebox.askyesno', return_value=False), patch('ui.threading.Thread') as thread:
            self.app.start_connection_check()
            thread.assert_not_called()

    def test_connection_check_reports_results_and_preserves_assessment(self):
        self.app.load_sample()
        report = self.app.current_report_path
        identities = list(self.app.identities)
        connection = MagicMock()
        for result, expected in ((connection, 'open'), (ConnectionRefusedError(), 'refused'),
                                 (TimeoutError(), 'timed out'), (OSError('unreachable'), 'connection error')):
            with self.subTest(expected=expected), patch('ui.socket.create_connection') as connect:
                if isinstance(result, OSError):
                    connect.side_effect = result
                else:
                    connect.return_value = result
                self.app._connection_check_worker('192.0.2.11')
                self.app._poll()
                connect.assert_called_once_with(('192.0.2.11', 44818), timeout=3.0)
                self.assertIn(expected, self.app.status.get())
                self.assertIn('192.0.2.11', self.app.status.get())
                if expected == 'timed out':
                    self.assertIn('adapter IPv4 address/subnet', self.app.status.get())
                    self.assertIn('Firewall filtering is also possible', self.app.status.get())
                self.assertEqual(self.app.current_report_path, report)
                self.assertEqual(self.app.identities, identities)
        connection.__exit__.assert_called_once()

    def test_changed_target_saves_pending_report_under_original_scope(self):
        self.app.load_sample()
        self.app.report_is_current = False
        self.app.target.set('192.0.2.11')
        self.app.operator.set('New scope')
        with patch('ui.ReportGenerator.save') as save, patch('ui.messagebox.askyesno', return_value=True):
            self.assertTrue(self.app._confirm_replace())
        self.assertEqual(save.call_args.args[1]['scope']['target'], '192.0.2.10')
        self.assertEqual(save.call_args.args[1]['scope']['operator_and_scope'], 'SAMPLE / synthetic training dataset')

    def test_target_change_clears_old_policy(self):
        from modules.policy import SecurityProfile
        self.app.security_profile = SecurityProfile('Policy', '192.0.2.10', 'ref', 'network', {'CIP-01': 'deny'})
        self.app._reset('192.0.2.11', 'Lab', 'live', 'Starting', authorized=True)
        self.assertIsNone(self.app.security_profile)

    def test_queued_error_is_inconclusive(self):
        self.app.events.put(('error', 'timed out'))
        self.app._poll()
        self.assertFalse(self.app.busy)
        self.assertIn('inconclusive', self.app.outcome)
        self.assertEqual(self.app.assessment.observations(self.app.identities), [])

    def test_queued_suite_error_identifies_the_failed_operation(self):
        self.app.events.put(('suite_error', 'unexpected failure'))
        self.app._poll()
        self.assertIn('Suite failed', self.app.outcome)
        self.assertIn('unexpected failure', self.app.outcome)

    def test_connection_timeout_shows_no_requests_and_zero_progress(self):
        from modules.live_tests import LiveTestRunner
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        with patch('ui.messagebox.askyesno', return_value=True), patch('ui.threading.Thread'):
            self.app.start_suite()
        with patch('core.connection.socket.create_connection', side_effect=TimeoutError('timed out')):
            run = LiveTestRunner().run('192.0.2.10', 'Lab / ticket', True)
        self.app.events.put(('suite', run))
        self.app._poll()
        self.assertEqual(self.app.progress_value.get(), 0)
        self.assertIn('No requests sent', self.app.progress_text.get())
        self.assertIn('TCP connection to 192.0.2.10:44818 timed out', self.app.progress_text.get())
        self.assertEqual(self.app.live_tree.item('ENIP-01', 'values')[1], '0%')
        self.assertEqual(run['exchanges'], [])

    def test_unsaved_notes_are_not_lost_on_selection(self):
        self.app.catalog.selection_set('EIP-01')
        self.app._select_surface()
        self.app.notes.insert('1.0', 'Unsaved evidence')
        self.app.catalog.selection_set('EIP-02')
        with patch('ui.messagebox.askyesno', return_value=False):
            self.app._select_surface()
            self.app._select_surface()
        self.assertEqual(self.app.selected, 'EIP-01')
        self.assertEqual(self.app.notes.get('1.0', 'end').strip(), 'Unsaved evidence')

    def test_live_probe_scope_busy_state_and_success(self):
        self.app.operator.set('Tester / lab ticket')
        self.app.authorized.set(True)
        with patch('ui.messagebox.askyesno', return_value=True), patch('ui.threading.Thread') as thread:
            self.app.start_probe()
            self.assertTrue(self.app.busy)
            self.assertEqual(str(self.app.target_entry.cget('state')), 'disabled')
            self.app.start_probe()
            thread.assert_called_once()
        self.app.events.put(('success', []))
        self.app._poll()
        self.assertFalse(self.app.busy)
        self.assertIn('inconclusive', self.app.outcome)
        self.app.authorized.set(False)
        report = self.app.build_report()
        self.assertEqual(report['scope']['mode'], 'live')
        self.assertTrue(report['scope']['authorization_attested'])
        self.assertIsNotNone(report['scope']['observed_at_utc'])

    def test_probe_worker_records_completion_time_for_report(self):
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        with patch('ui.messagebox.askyesno', return_value=True), patch('ui.threading.Thread'):
            self.app.start_probe()
        with patch('ui.Discovery.discover', return_value=[]):
            self.app._probe_worker('192.0.2.10')
        self.app._poll()
        scope = self.app.build_report()['scope']
        self.assertIsNotNone(scope['observed_at_utc'])
        self.assertIsNotNone(scope['completed_at_utc'])
        self.assertLessEqual(scope['observed_at_utc'], scope['completed_at_utc'])

    def test_failed_suite_reports_its_operation_and_completion_time(self):
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        with patch('ui.messagebox.askyesno', return_value=True), patch('ui.threading.Thread'):
            self.app.start_suite()
        with patch('ui.LiveTestRunner.run', side_effect=RuntimeError('unexpected failure')):
            self.app._suite_worker('192.0.2.10', 'Lab / ticket', self.app.cancel_run)
        self.app._poll()
        scope = self.app.build_report()['scope']
        self.assertEqual(scope['request'], 'Bounded Identity/CIP baseline')
        self.assertIsNotNone(scope['completed_at_utc'])
        self.assertIn('unexpected failure', scope['outcome'])
        self.assertTrue(self.app.report_is_current)
        self.assertTrue(self.app.current_report_path.is_file())

    def test_desktop_window_layout(self):
        self.root.deiconify()
        for width, height in ((1180, 820), (820, 650)):
            self.root.geometry(f'{width}x{height}')
            self.root.update()
            for widget in (self.app.open_report_button, self.app.tools_button, self.app.check_button,
                           self.app.suite_button, self.app.live_tree, self.app.inventory):
                with self.subTest(size=(width, height), widget=widget):
                    self.assertTrue(widget.winfo_ismapped())
                    self.assertGreater(widget.winfo_height(), 20)
                    self.assertLessEqual(widget.winfo_rootx() + widget.winfo_width(),
                                         self.root.winfo_rootx() + self.root.winfo_width())
                    self.assertLessEqual(widget.winfo_rooty() + widget.winfo_height(),
                                         self.root.winfo_rooty() + self.root.winfo_height())
            self.assertTrue(self.app.progress_bar.winfo_ismapped())
            self.assertGreaterEqual(self.app.progress_bar.winfo_height(), 10)
            self.assertLessEqual(self.app.live_tree.winfo_rootx() + self.app.live_tree.winfo_width(),
                                 self.app.inventory.winfo_rootx())
            self.assertGreaterEqual(self.app.live_tree.winfo_height(), 100)
            for widget in (self.app.select_all_button, self.app.clear_button):
                self.assertTrue(widget.winfo_ismapped())
                self.assertLessEqual(widget.winfo_rootx() + widget.winfo_width(),
                                     self.app.inventory.winfo_rootx())
            self.assertGreaterEqual(self.app.live_tree.winfo_height(), 100)
            self.app._set_busy(True)
            self.root.update()
            self.assertTrue(self.app.stop_button.winfo_ismapped())
            self.assertFalse(self.app.suite_button.winfo_ismapped())
            self.app._set_busy(False)
            self.app.show_workbook()
            self.root.update()
            self.assertTrue(self.app.workbook_tree.winfo_ismapped())
            self.assertGreaterEqual(self.app.workbook_tree.winfo_height(), 100)
            self.assertLessEqual(self.app.workbook_tree.winfo_rootx() + self.app.workbook_tree.winfo_width(),
                                 self.app.inventory.winfo_rootx())
            self.assertLessEqual(self.app.workbook_details.winfo_rooty() + self.app.workbook_details.winfo_height(),
                                 self.root.winfo_rooty() + self.root.winfo_height())
            self.app.test_tabs.select(0)
            self.root.update()
        self.app.show_surface()
        self.root.update()
        self.assertTrue(self.app.catalog.winfo_ismapped())
        self.assertTrue(self.app.notes.winfo_ismapped())
        self.assertTrue(self.app.save_button.winfo_ismapped())

    def test_surface_window_preserves_unsaved_review_when_hidden(self):
        self.app.show_surface()
        self.app.catalog.selection_set('EIP-01')
        self.app._select_surface()
        self.app.notes.insert('1.0', 'Unsaved evidence')
        self.app.surface_window.withdraw()
        self.app.show_surface()
        self.assertEqual(self.app.notes.get('1.0', 'end').strip(), 'Unsaved evidence')

    def test_progress_events_do_not_finish_run_or_erase_logs(self):
        import threading
        from modules.live_tests import LiveTestRunner
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        with patch('ui.messagebox.askyesno', return_value=True), patch('ui.threading.Thread'):
            self.app.start_suite()
        self.app.events.put(('progress', 'ENIP-01: starting identity test'))
        self.app._poll()
        self.assertTrue(self.app.busy)
        self.assertIn('ENIP-01: starting identity test', self.app.inventory.get('1.0', 'end'))
        cancel = threading.Event()
        cancel.set()
        run = LiveTestRunner().run('192.0.2.10', 'Lab / ticket', True, cancel)
        self.app.events.put(('suite', run))
        self.app._poll()
        self.assertFalse(self.app.busy)
        self.assertIn('ENIP-01: starting identity test', self.app.inventory.get('1.0', 'end'))
        self.assertIn('cancelled', self.app.inventory.get('1.0', 'end'))

    def test_worker_progress_reaches_live_logs(self):
        import threading
        from test_protocol import SimulatedSocket
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        with patch('ui.messagebox.askyesno', return_value=True), patch('ui.threading.Thread'):
            self.app.start_fuzz()
        with patch('core.connection.socket.create_connection', return_value=SimulatedSocket()), patch(
            'threading.Event.wait', return_value=False
        ):
            self.app._suite_worker('192.0.2.10', 'Lab / ticket', threading.Event(), True)
        self.app._poll()
        logs = self.app.inventory.get('1.0', 'end')
        self.assertIn('FUZ-01: starting', logs)
        self.assertIn('FUZ-01: observed', logs)
        self.assertIn('Live suite completed', logs)
        self.assertFalse(self.app.busy)

    def test_live_suite_results_and_stop(self):
        import threading
        from modules.live_tests import LiveTestRunner
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        with patch('ui.messagebox.askyesno', return_value=True), patch('ui.threading.Thread'):
            self.app.start_suite()
        self.assertTrue(self.app.busy)
        self.app.stop_suite()
        self.assertTrue(self.app.cancel_run.is_set())
        cancel = threading.Event()
        cancel.set()
        run = LiveTestRunner().run('192.0.2.10', 'Lab / ticket', True, cancel)
        self.app.events.put(('suite', run))
        self.app._poll()
        self.assertFalse(self.app.busy)
        self.assertEqual(self.app.build_report()['live_test_run']['outcome'], 'cancelled')
        self.assertTrue(self.app.report_is_current)
        self.assertTrue(self.app.current_report_path.is_file())
        self.assertEqual(self.app.live_tree.item('CIP-01', 'values')[2], '[-] Not run')

    def test_single_live_selection_starts_only_selected_case(self):
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        self.app.live_tree.selection_set('CIP-03')
        with patch('ui.messagebox.askyesno', return_value=True) as confirm, patch('ui.threading.Thread') as thread:
            self.app.start_selected()
        self.assertIn('CIP-03', confirm.call_args.args[1])
        self.assertEqual(thread.call_args.kwargs['args'][3:], (False, ('CIP-03',)))
        self.assertTrue(self.app.busy)
        self.assertEqual(str(self.app.suite_button.cget('state')), 'disabled')

    def test_selected_case_results_reach_ui_and_report(self):
        from test_live_tests import DeviceSocket
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        self.app.live_tree.selection_set('CIP-03')
        with patch('ui.messagebox.askyesno', return_value=True), patch('ui.threading.Thread') as thread:
            self.app.start_selected()
        device = DeviceSocket()
        with patch('core.connection.socket.create_connection', return_value=device), patch(
            'threading.Event.wait', return_value=False
        ):
            self.app._suite_worker(*thread.call_args.kwargs['args'])
        self.app._poll()
        self.assertEqual(device.commands, [0x65, 0x6F, 0x66])
        self.assertEqual(self.app.live_tree.item('CIP-03', 'values')[2], '[i] Observed')
        self.assertEqual(self.app.live_tree.item('CIP-03', 'values')[1], '100%')
        self.assertEqual(self.app.live_tree.item('CIP-04', 'values')[2], '[-] Not run')
        report = self.app.build_report()
        self.assertEqual(report['live_test_run']['selected_case'], 'CIP-03')
        self.assertEqual(report['reproduction']['cli_arguments'][-2:], ['--case', 'CIP-03'])
        evidence = self.app.current_report_path.with_suffix('.evidence.json')
        self.assertEqual(json.loads(evidence.read_text(encoding='utf-8')), report['live_test_run']['exchanges'])
        self.assertEqual(hashlib.sha256(evidence.read_bytes()).hexdigest(),
                         report['live_test_run']['evidence_sha256'])
        self.app.include_evidence.set(True)
        with patch('ui.ReportGenerator.save') as save:
            self.assertTrue(self.app.save_current_report())
        self.assertTrue(save.call_args.kwargs['include_packet_evidence'])

    def test_selected_fuzz_case_requires_separate_confirmation(self):
        self.app.show_fuzz_selection()
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        self.app.live_tree.selection_set('FUZ-02')
        with patch('ui.messagebox.askyesno', return_value=False) as confirm, patch('ui.threading.Thread') as thread:
            self.app.start_selected()
        self.assertIn('FUZ-02', confirm.call_args.args[1])
        self.assertIn('Fuzzing can crash', confirm.call_args.args[1])
        thread.assert_not_called()
        with patch('ui.messagebox.askyesno', return_value=True), patch('ui.threading.Thread') as thread:
            self.app.start_selected()
        self.assertEqual(thread.call_args.kwargs['args'][3:], (True, ('FUZ-02',)))

    def test_multiple_cases_can_be_selected_and_run_together(self):
        from test_live_tests import DeviceSocket
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        self.app.live_tree.selection_set(('CIP-02', 'CIP-04'))
        with patch('ui.messagebox.askyesno', return_value=True) as confirm, patch('ui.threading.Thread') as thread:
            self.app.start_selected()
        self.assertIn('CIP-02', confirm.call_args.args[1])
        self.assertIn('CIP-04', confirm.call_args.args[1])
        device = DeviceSocket()
        with patch('core.connection.socket.create_connection', return_value=device), patch(
            'threading.Event.wait', return_value=False
        ):
            self.app._suite_worker(*thread.call_args.kwargs['args'])
        self.app._poll()
        self.assertEqual(device.commands, [0x65, 0x6F, 0x6F, 0x66])
        self.assertEqual([device.requests[1][-1], device.requests[2][-1]], [2, 4])
        report = self.app.build_report()
        self.assertEqual(report['live_test_run']['selected_cases'], ['CIP-02', 'CIP-04'])
        self.assertEqual(self.app.live_tree.item('CIP-02', 'values')[2], '[i] Observed')
        self.assertEqual(self.app.live_tree.item('CIP-04', 'values')[2], '[i] Observed')
        self.assertEqual(self.app.live_tree.item('CIP-03', 'values')[2], '[-] Not run')

    def test_ctrl_click_selects_multiple_test_rows(self):
        self.app.clear_selection()
        self.root.deiconify()
        self.root.update()
        tree = self.app.live_tree
        tree.see('CIP-03')
        self.root.update()
        for identifier, control in (('CIP-01', False), ('CIP-03', True)):
            x, y, width, height = tree.bbox(identifier)
            event = '<Control-Button-1>' if control else '<Button-1>'
            release = '<Control-ButtonRelease-1>' if control else '<ButtonRelease-1>'
            tree.event_generate(event, x=x + 5, y=y + height // 2)
            tree.event_generate(release, x=x + 5, y=y + height // 2)
            self.root.update()
        self.assertEqual(set(tree.selection()), {'CIP-01', 'CIP-03'})

    def test_checkboxes_select_and_toggle_independently(self):
        self.app.clear_selection()
        self.root.deiconify()
        self.root.update()
        tree = self.app.live_tree
        for identifier in ('ENIP-01', 'ENIP-02', 'ENIP-01'):
            tree.see(identifier)
            self.root.update()
            x, y, _, height = tree.bbox(identifier, '#0')
            tree.event_generate('<Button-1>', x=x + 5, y=y + height // 2)
            tree.event_generate('<ButtonRelease-1>', x=x + 5, y=y + height // 2)
            self.root.update()
        self.assertEqual(tree.selection(), ('ENIP-02',))
        self.assertEqual(tree.item('ENIP-01', 'text'), '[ ]')
        self.assertEqual(tree.item('ENIP-02', 'text'), '[x]')

    def test_select_baseline_excludes_fuzz(self):
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        self.app.select_all_runnable()
        self.assertIn('CIP-01', self.app.live_tree.selection())
        self.assertNotIn('ENIP-06', self.app.live_tree.selection())
        self.assertNotIn('FUZ-01', self.app.live_tree.selection())
        self.app.clear_selection()
        self.assertEqual(self.app.live_tree.selection(), ())

    def test_udp_discovery_requires_explicit_selection_and_confirmation(self):
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        self.app.live_tree.selection_set('ENIP-06')
        with patch('ui.messagebox.askyesno', return_value=True) as confirm, \
                patch.object(self.app, '_confirm_replace', return_value=True), \
                patch('ui.threading.Thread') as thread:
            self.app.start_selected()

        self.assertIn('192.0.2.10:44818/UDP', confirm.call_args.args[1])
        self.assertIn('one unicast request', confirm.call_args.args[1])
        self.assertIn('ENIP-06', confirm.call_args.args[1])
        self.assertEqual(self.app.progress_cases, {'ENIP-06'})
        self.assertEqual(thread.call_args.kwargs['args'][-1], ('ENIP-06',))

    def test_progress_counts_only_selected_finished_operations(self):
        self.app._begin_progress(('CIP-01', 'FUZ-02', 'FUZ-03'))
        self.assertEqual(self.app.live_tree.item('CIP-01', 'values')[1], '0%')
        self.app._record_progress('CIP-01: starting read')
        self.assertEqual(self.app.live_tree.item('CIP-01', 'values')[1], '50%')
        self.app._record_progress('CIP-01: request finished; waiting for classification')
        self.assertEqual(self.app.live_tree.item('CIP-01', 'values')[1], '90%')
        for message in ('ENIP-04: request finished; supporting session',
                        'CIP-01: starting read',
                        'CIP-01: request finished; see final result',
                        'CIP-01: observed - response',
                        'FUZ-02: starting fuzz',
                        'FUZ-02: inconclusive - timeout',
                        'FUZ-03: not_run - cancelled'):
            self.app._record_progress(message)
        self.assertEqual(self.app.finished_cases, {'CIP-01', 'FUZ-02'})
        self.assertIn('2 / 3 selected tests finished', self.app.progress_text.get())
        self.assertEqual(self.app.progress_value.get(), 66)
        self.assertEqual(self.app.live_tree.item('CIP-01', 'values')[1], '100%')
        self.assertEqual(self.app.live_tree.item('FUZ-02', 'values')[1], '100%')
        self.assertEqual(self.app.live_tree.item('FUZ-03', 'values')[1], '0%')

    def test_replacement_confirmation_preserves_or_replaces_saved_evidence(self):
        self.app.load_sample()
        identity = self.app.identities[0]
        with patch('ui.messagebox.askyesno', return_value=False):
            self.app.new_assessment()
        self.assertEqual(self.app.identities, [identity])
        with patch('ui.messagebox.askyesno', return_value=True):
            self.app.new_assessment()
        self.assertEqual(self.app.identities, [])
        self.assertEqual(self.app.mode, 'manual')

    def test_sample_reports_are_numbered_and_open_latest_report(self):
        self.app.load_sample()
        first_report = self.app.current_report_path
        self.assertTrue(first_report.is_file())
        self.assertEqual(first_report.name, 'ethernet-ip-sample-192.0.2.10.pdf')
        with patch('ui.messagebox.askyesno', return_value=True):
            self.app.load_sample()
        latest_report = self.app.current_report_path
        self.assertEqual(latest_report.name, 'ethernet-ip-sample-192.0.2.10_2.pdf')
        self.assertEqual(self.app.current_report_number, 2)
        self.assertEqual(self.app.open_report_button.cget('text'), 'Open current report (#2)')
        with patch('ui.os.startfile', create=True) as startfile:
            self.assertTrue(self.app.open_current_report())
        startfile.assert_called_once_with(str(latest_report))

    def test_report_save_failure_is_shown(self):
        self.app.load_sample()
        self.app.report_is_current = False
        with patch('ui.ReportGenerator.save', side_effect=OSError('disk error')), \
                patch('ui.messagebox.showerror') as error:
            self.assertFalse(self.app.save_current_report())
        error.assert_called_once()
        self.assertFalse(self.app.report_is_current)

    def test_replacement_blocks_unsaved_review_and_changed_scope(self):
        self.app.load_sample()
        self.app.catalog.selection_set('EIP-01')
        self.app._select_surface()
        self.app.notes.insert('1.0', 'Unsaved evidence')
        with patch('ui.messagebox.askyesno', return_value=True), patch('ui.messagebox.showwarning') as warning:
            self.app.new_assessment()
        warning.assert_called_once()
        self.assertEqual(self.app.notes.get('1.0', 'end').strip(), 'Unsaved evidence')
        self.app.notes.delete('1.0', 'end')
        self.app.target.set('192.0.2.11')
        with patch('ui.messagebox.askyesno', return_value=True):
            self.app.new_assessment()
        self.assertEqual(self.app.scope_target, '192.0.2.11')

    def test_mixed_selection_requires_additional_fuzz_confirmation(self):
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        self.app.live_tree.selection_set(('CIP-01', 'FUZ-02'))
        with patch('ui.messagebox.askyesno', side_effect=[True, False]) as confirm, patch('ui.threading.Thread') as thread:
            self.app.start_selected()
        self.assertEqual(confirm.call_count, 2)
        self.assertIn('Fuzzing can crash', confirm.call_args_list[1].args[1])
        thread.assert_not_called()
        with patch('ui.messagebox.askyesno', side_effect=[True, True]), patch('ui.threading.Thread') as thread:
            self.app.start_selected()
        self.assertEqual(thread.call_args.kwargs['args'][3:], (False, ('CIP-01', 'FUZ-02'), True))

    def test_mixed_selection_results_and_report_cover_both_phases(self):
        from test_live_tests import DeviceSocket
        from test_protocol import SimulatedSocket
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        self.app.live_tree.selection_set(('CIP-01', 'FUZ-02'))
        with patch('ui.messagebox.askyesno', side_effect=[True, True]), patch('ui.threading.Thread') as thread:
            self.app.start_selected()
        baseline, fuzz = DeviceSocket(), SimulatedSocket()
        with patch('core.connection.socket.create_connection', side_effect=[baseline, fuzz]), patch(
            'threading.Event.wait', return_value=False
        ):
            self.app._suite_worker(*thread.call_args.kwargs['args'])
        self.app._poll()
        self.assertEqual(self.app.live_tree.item('CIP-01', 'values')[2], '[i] Observed')
        self.assertEqual(self.app.live_tree.item('FUZ-02', 'values')[2], '[i] Observed')
        self.assertEqual(self.app.build_report()['live_test_run']['selected_cases'], ['CIP-01', 'FUZ-02'])
        self.assertTrue(self.app.build_report()['live_test_run']['exchanges'])

    def test_non_executable_rows_are_in_coverage_not_runnable_list(self):
        self.assertFalse(self.app.live_tree.exists('ETH-AUTH-001'))
        self.assertTrue(self.app.coverage_tree.exists('ETH-AUTH-001'))
        self.app.show_coverage()
        self.root.update()
        self.assertTrue(self.app.coverage_tree.winfo_ismapped())
        self.app.coverage_tree.selection_set('ETH-AUTH-001')
        self.app._select_coverage()
        self.assertIn('excluded_active_write', self.app.coverage_details.get('1.0', 'end'))

    def test_workbook_tab_lists_all_cases_and_explains_coverage(self):
        from modules.test_plan import BASELINE_CASES

        self.root.deiconify()
        self.app.show_workbook()
        self.root.update()
        tree = self.app.workbook_tree
        self.assertTrue(tree.winfo_ismapped())
        self.assertEqual(set(tree.get_children()), {case.identifier for case in BASELINE_CASES})
        self.assertEqual(tree.item('ETH-FUZ-002', 'values')[1], 'Partial: fuzz')
        tree.selection_set('ETH-FUZ-002')
        self.app._select_workbook_case()
        detail = self.app.workbook_details.get('1.0', 'end')
        self.assertIn('Invalid Class IDs', detail)
        self.assertIn('SRS: 15.005', detail)
        self.assertIn('Related runnable tests: FUZ-01', detail)
        self.assertIn('not all invalid class IDs', detail)
        tree.selection_set('ETH-AUTH-001')
        self.app._select_workbook_case()
        detail = self.app.workbook_details.get('1.0', 'end')
        self.assertIn('Excluded: write', detail)
        self.assertIn('Related runnable tests: None', detail)
        self.assertFalse(self.app.live_tree.exists('ETH-AUTH-001'))

    def test_no_selection_does_not_start_test(self):
        self.app.clear_selection()
        with patch('ui.messagebox.showinfo') as info, patch('ui.threading.Thread') as thread:
            self.app.start_selected()
        info.assert_called_once()
        thread.assert_not_called()

    def test_fuzz_requires_authorization_and_confirmation(self):
        self.app.operator.set('Lab / ticket')
        with patch('ui.messagebox.showerror'), patch('ui.threading.Thread') as thread:
            self.app.start_fuzz()
            thread.assert_not_called()
        self.app.authorized.set(True)
        with patch('ui.messagebox.askyesno', return_value=False), patch('ui.threading.Thread') as thread:
            self.app.start_fuzz()
            thread.assert_not_called()
        with patch('ui.messagebox.askyesno', return_value=True), patch('ui.threading.Thread') as thread:
            self.app.start_fuzz()
            self.assertTrue(self.app.busy)
            self.assertTrue(thread.call_args.kwargs['args'][3])
        self.app.stop_suite()
        self.assertTrue(self.app.cancel_run.is_set())

    def test_fuzz_results_are_visible_and_exportable(self):
        import threading
        from modules.fuzz_tests import FuzzTestRunner
        self.app.operator.set('Lab / ticket')
        self.app.authorized.set(True)
        with patch('ui.messagebox.askyesno', return_value=True), patch('ui.threading.Thread'):
            self.app.start_fuzz()
        cancel = threading.Event()
        cancel.set()
        run = FuzzTestRunner().run('192.0.2.10', 'Lab / ticket', True, cancel, fuzz_authorized=True)
        self.app.events.put(('suite', run))
        self.app._poll()
        self.assertEqual(self.app.live_tree.item('FUZ-01', 'values')[2], '[-] Not run')
        report = self.app.build_report()
        self.assertEqual(report['scope']['request'], 'Bounded CIP fuzz suite')
        self.assertTrue(report['live_test_run']['fuzz_authorization_attested'])

    def test_close_during_run_waits_for_cleanup(self):
        self.app._set_busy(True)
        with patch('ui.messagebox.askyesno', return_value=True), patch.object(self.root, 'destroy') as destroy:
            self.app.close_window()
            self.assertTrue(self.app.cancel_run.is_set())
            self.assertTrue(self.app.closing)
            destroy.assert_not_called()
            self.app.events.put(('error', 'Cancelled before connection'))
            self.app._poll()
            destroy.assert_called_once()


if __name__ == '__main__':
    unittest.main()