import ast
import importlib
import json
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from core import database, device_profile


ROOT = Path(__file__).resolve().parents[1]
CORE_MODULES = {
    "com_port_manager", "database", "device_manager", "device_profile",
    "findings", "hardware_helpers", "packet_analysis",
    "reconnect_cycles", "report_generator", "report_paths", "serial_evidence", "test_runner",
    "test_suite", "theme", "usb_class_mapper",
    "usb_device_manager", "win_usb_descriptors",
}


class ProjectLayoutTests(unittest.TestCase):
    def test_entry_points_and_package_initializer_remain_in_root(self):
        self.assertEqual(
            {path.name for path in ROOT.glob("*.py")},
            {"__init__.py", "main.py", "plugin.py"},
        )
        self.assertTrue((ROOT / "core" / "__init__.py").is_file())
        self.assertEqual(
            {path.stem for path in (ROOT / "core").glob("*.py")} - {"__init__"},
            CORE_MODULES,
        )

    def test_every_core_module_imports_from_its_package(self):
        for module in sorted(CORE_MODULES):
            with self.subTest(module=module):
                imported = importlib.import_module(f"core.{module}")
                self.assertEqual(Path(imported.__file__).resolve(), ROOT / "core" / f"{module}.py")

    def test_device_profiles_still_resolve_to_root_assets(self):
        self.assertEqual(Path(device_profile.PROFILE_DIR), ROOT / "device_profiles")
        profiles = device_profile.load_profiles()
        self.assertTrue(profiles)
        self.assertIn("generic_serial.json", {profile["_source"] for profile in profiles})

    def test_discovered_profiles_are_command_free_and_reused_by_vid_pid(self):
        device = {
            "usb_backed": True, "vid": "1234", "pid": "abcd",
            "name": "Device", "manufacturer": "Vendor", "serial": "private",
        }
        with tempfile.TemporaryDirectory() as folder, \
             patch.object(device_profile, "PROFILE_DIR", folder), \
             patch.object(device_profile.sys, "frozen", False, create=True):
            path = Path(device_profile.create_discovered_profile(device))
            profile = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(profile["match"], {"vid": "1234", "pid": "ABCD"})
            self.assertEqual(profile["commands"], [])
            self.assertNotIn("private", path.read_text(encoding="utf-8"))
            self.assertIsNone(device_profile.create_discovered_profile(dict(device, serial="other")))
            self.assertEqual(len(list(Path(folder).glob("*.json"))), 1)
            self.assertEqual(device_profile.commands(device_profile.find_profile(device)), [])

    def test_existing_profile_is_not_replaced_and_invalid_ids_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder, \
             patch.object(device_profile, "PROFILE_DIR", folder), \
             patch.object(device_profile.sys, "frozen", False, create=True):
            existing = Path(folder) / "vendor.json"
            original = '{"match":{"vid":"15A2","pid":"0400"},"commands":[{"payload":"known"}]}'
            existing.write_text(original, encoding="utf-8")
            self.assertIsNone(device_profile.create_discovered_profile({
                "usb_backed": True, "vid": "15A2", "pid": "0400",
            }))
            self.assertEqual(existing.read_text(encoding="utf-8"), original)
            self.assertIsNone(device_profile.create_discovered_profile({
                "usb_backed": False, "vid": "1234", "pid": "5678",
            }))
            with self.assertRaisesRegex(ValueError, "VID and PID"):
                device_profile.create_discovered_profile({
                    "usb_backed": True, "vid": "N/A", "pid": "5678",
                })

    def test_existing_wildcard_profile_keeps_priority_over_discovery(self):
        device = {"usb_backed": True, "vid": "1234", "pid": "5678"}
        with tempfile.TemporaryDirectory() as folder, \
             patch.object(device_profile, "PROFILE_DIR", folder), \
             patch.object(device_profile.sys, "frozen", False, create=True):
            (Path(folder) / "vendor.json").write_text(
                '{"match":{"vid":"1234","pid":"*"},"commands":[{"payload":"known"}]}',
                encoding="utf-8",
            )
            self.assertIsNotNone(device_profile.create_discovered_profile(device))
            self.assertEqual(device_profile.find_profile(device)["_source"], "vendor.json")

    def test_packaged_generated_profiles_are_persistent_and_load_with_bundled_profiles(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            bundled = root / "bundle"
            bundled.mkdir()
            (bundled / "generic.json").write_text(
                '{"default":true,"commands":[]}', encoding="utf-8"
            )
            device = {"usb_backed": True, "vid": "1234", "pid": "5678"}
            with patch.object(device_profile, "PROFILE_DIR", str(bundled)), \
                 patch.object(device_profile.sys, "frozen", True, create=True), \
                 patch.dict(os.environ, {"LOCALAPPDATA": folder}):
                path = Path(device_profile.create_discovered_profile(device))
                self.assertEqual(path.parent, root / "USB_Pentest_Framework" / "device_profiles")
                self.assertEqual(
                    device_profile.find_profile(device)["_source"], "auto_1234_5678.json"
                )
                self.assertIsNone(device_profile.create_discovered_profile(device))

    def test_source_history_uses_usb_directory_from_any_working_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            usb = root / "plugins" / "usb"
            core = usb / "core"
            core.mkdir(parents=True)
            target = usb / "usb_tests.db"
            old_database = root / "usb_tests.db"
            old_database.write_bytes(b"existing history")
            old_cwd = os.getcwd()
            try:
                os.chdir(root)
                with patch.object(database, "__file__", str(core / "database.py")), \
                     patch.object(database.sys, "frozen", False, create=True):
                    history = database.TestHistoryDB()
                    history.save_result("first", "device", "profile", "PASS")
                    second = database.TestHistoryDB()
                    second.save_result("second", "device", "profile", "FAIL")
                self.assertEqual(history.path, target)
                self.assertEqual(old_database.read_bytes(), b"existing history")
                with closing(sqlite3.connect(target)) as connection:
                    self.assertEqual(connection.execute("SELECT COUNT(*) FROM test_history").fetchone()[0], 2)
            finally:
                os.chdir(old_cwd)

    def test_source_launch_uses_repository_root_for_reports(self):
        import main
        old_cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as folder:
            try:
                os.chdir(folder)
                with patch.object(main, "QApplication") as application, \
                     patch.object(main, "MainWindow") as window, \
                     patch.object(main.sys, "frozen", False, create=True), \
                     self.assertRaises(SystemExit):
                    application.return_value.exec.return_value = 0
                    window.side_effect = lambda: self.assertEqual(Path.cwd(), ROOT.parents[1]) or Mock()
                    main.main()
                window.assert_called_once_with()
            finally:
                os.chdir(old_cwd)

    def test_frozen_history_uses_persistent_local_app_data(self):
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(database.sys, "frozen", True, create=True), \
                 patch.dict(os.environ, {"LOCALAPPDATA": folder}):
                history = database.TestHistoryDB()
                history.save_result("now", "device", "profile", "PASS")
            target = Path(folder) / "USB_Pentest_Framework" / "usb_tests.db"
            self.assertEqual(history.path, target)
            with closing(sqlite3.connect(target)) as connection:
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM test_history").fetchone()[0], 1)

    def test_no_source_imports_removed_root_modules(self):
        sources = [ROOT / "main.py"]
        for folder in ("core", "ui", "plugins", "tests"):
            sources.extend((ROOT / folder).rglob("*.py"))
        for source in sources:
            tree = ast.parse(source.read_bytes(), filename=str(source))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    imports = [node.module.split(".")[0]] if node.module else []
                else:
                    continue
                with self.subTest(source=str(source.relative_to(ROOT)), line=node.lineno):
                    self.assertFalse(CORE_MODULES.intersection(imports))
