import os
import tempfile
import tkinter as tk
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from modules.security import SecurityAssessment
from report_center import ReportCenter
from reports.pdf import read_report_metadata
from reports.report import ReportGenerator


class ReportCenterTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.root = tk.Tk()
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.deleted = MagicMock()
        self.center = ReportCenter(self.root, lambda: self.folder, self.deleted)

    def add(self, name, metadata=None, modified=1_000_000_000):
        path = self.folder / name
        path.write_bytes(b'%PDF-1.4 /Keywords (MSOL-EIP|' + '|'.join(metadata).encode() + b')' if metadata else b'x')
        os.utime(path, (modified, modified))

    def names(self):
        return list(self.center.table.get_children())

    def load(self):
        self.add('ethernet-ip-live-192.0.2.10.pdf', ('PASS', 'CIP-01', '192.0.2.10'))
        self.add('ethernet-ip-live-192.0.2.10.evidence.json')
        self.add('ethernet-ip-live-192.0.2.11_2.pdf', ('FAIL', 'FUZ-01', '192.0.2.11'), 1_000_000_100)
        self.add('ethernet-ip-manual-192.0.2.12.pdf', modified=1_000_000_050)
        self.add('notes.txt')
        self.assertTrue(self.center.refresh())

    def test_lists_reports_newest_first_with_metadata(self):
        self.load()
        self.assertEqual(self.names(), [
            'ethernet-ip-live-192.0.2.11_2.pdf', 'ethernet-ip-manual-192.0.2.12.pdf',
            'ethernet-ip-live-192.0.2.10.pdf', 'ethernet-ip-live-192.0.2.10.evidence.json'])
        values = {name: self.center.table.item(name, 'values') for name in self.names()}
        self.assertEqual(values['ethernet-ip-live-192.0.2.10.evidence.json'][1:5],
                         ('Evidence', 'PASS', 'CIP-01', '192.0.2.10'))
        self.assertEqual(values['ethernet-ip-manual-192.0.2.12.pdf'][2:5], ('-', '-', '192.0.2.12'))

    def test_filters_drop_a_hidden_selection(self):
        self.load()
        self.center.table.selection_set('ethernet-ip-live-192.0.2.10.pdf')
        self.center.result_filter.set('FAIL')
        self.assertEqual(self.names(), ['ethernet-ip-live-192.0.2.11_2.pdf'])
        self.assertIsNone(self.center.selected_path())
        self.assertEqual(str(self.center.delete_button.cget('state')), 'disabled')
        self.center.result_filter.set('Other')
        self.assertEqual(self.names(), ['ethernet-ip-manual-192.0.2.12.pdf'])
        self.center.result_filter.set('All results')
        self.center.search.set('192.0.2.10 cip-01')
        self.center.type_filter.set('Evidence')
        self.assertEqual(self.names(), ['ethernet-ip-live-192.0.2.10.evidence.json'])
        self.center.search.set('nothing')
        self.assertIn('No matches', self.center.count_text.get())

    def test_delete_needs_confirmation_and_removes_one_file(self):
        self.load()
        path = self.folder / 'ethernet-ip-live-192.0.2.10.pdf'
        self.center.table.selection_set(path.name)
        with patch('report_center.messagebox.askyesno', return_value=False):
            self.center.delete_selected()
        self.assertTrue(path.exists())
        self.deleted.assert_not_called()
        with patch('report_center.messagebox.askyesno', return_value=True):
            self.center.delete_selected()
        self.assertFalse(path.exists())
        self.assertTrue(path.with_suffix('.evidence.json').exists())
        self.deleted.assert_called_once_with(path)
        self.assertNotIn(path.name, self.names())

    def test_delete_refuses_a_report_changed_during_confirmation(self):
        self.load()
        path = self.folder / 'ethernet-ip-live-192.0.2.10.pdf'
        self.center.table.selection_set(path.name)

        def change(*_args, **_kwargs):
            path.write_bytes(b'new report content')
            return True

        with patch('report_center.messagebox.askyesno', side_effect=change), patch(
                'report_center.messagebox.showerror') as error:
            self.center.delete_selected()
        error.assert_called_once()
        self.assertTrue(path.exists())

    def test_open_uses_the_selected_file_and_reports_a_missing_one(self):
        self.load()
        path = self.folder / 'ethernet-ip-live-192.0.2.10.pdf'
        self.center.table.selection_set(path.name)
        with patch('report_center.os.startfile', create=True) as startfile:
            self.center.open_selected()
            startfile.assert_called_once_with(str(path))
            path.unlink()
            with patch('report_center.messagebox.showerror') as error:
                self.center.open_selected()
            error.assert_called_once()
            startfile.assert_called_once()

    def test_automatic_refresh_runs_only_while_shown(self):
        self.center.show()
        self.assertIsNotNone(self.center._timer)
        self.assertIn('No reports yet', self.center.count_text.get())
        self.center.hide()
        self.assertIsNone(self.center._timer)

    def test_saved_pdf_carries_readable_metadata(self):
        report = ReportGenerator().build('192.0.2.10', 'Lab', True, 'manual', 'Manual review', [], SecurityAssessment())
        path = self.folder / 'report.pdf'
        ReportGenerator().save(str(path), report)
        self.assertEqual(read_report_metadata(path), ('No test results', 'No live test suite', '192.0.2.10'))


if __name__ == '__main__':
    unittest.main()
