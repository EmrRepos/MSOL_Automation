# test_runner.py

import threading
import time

from datetime import datetime
from uuid import uuid4

from core.database import TestHistoryDB
from core.report_generator import ReportGenerator

from plugins.descriptor_test import DescriptorTest
from plugins.enumeration_test import EnumerationTest
from plugins.cdc_test import CDCValidationTest
from plugins.hid_test import HIDValidationTest
from plugins.storage_test import StorageValidationTest
from plugins.reconnect_test import ReconnectValidationTest
from plugins.stability_test import StabilityValidationTest
from plugins.endpoint_test import EndpointValidationTest
from plugins.enumeration_stress_test import EnumerationStressTest
from plugins.descriptor_robustness_test import DescriptorRobustnessTest
from plugins.cdc_security_review import CDCSecurityReview
from plugins.hid_attack_surface_review import HIDAttackSurfaceReview
from plugins.storage_exposure_review import StorageExposureReview
from plugins.serial_comm_test import SerialCommunicationTest
from plugins.security_descriptor_evidence import (
    DFUEntryEvidence,
    DriverExploitationEvidence,
    FirmwareUpdateEvidence,
    DeviceImpersonationEvidence,
    SecureBootRecoveryEvidence,
    FirmwareDowngradeEvidence,
    RuntimeFirmwareManipulationEvidence,
    PersistentMalwareDeliveryEvidence,
)
from plugins.usb_protocol_fuzzing import USBProtocolFuzzing
from plugins.malformed_descriptor_injection import MalformedDescriptorInjection
from plugins.security_cases import (
    UnauthorizedDeviceAccess,
    UnauthorizedConfigurationChanges,
    PrivilegeEscalation,
    AuthenticationBypass,
    ConfigurationExtraction,
    CryptographicKeyExtraction,
    SecurityControlBypass,
)
from core.test_suite import ApplicableSuite, SUITE_NAME

# Active serial security cases and the read-only descriptor-evidence cases run
# in addition to the three named security reviews. They share the standard
# plugin contract, so they are registered by their own ``name``.
_SECURITY_CASE_PLUGINS = (
    DriverExploitationEvidence,
    FirmwareUpdateEvidence,
    DeviceImpersonationEvidence,
    SecureBootRecoveryEvidence,
    FirmwareDowngradeEvidence,
    RuntimeFirmwareManipulationEvidence,
    PersistentMalwareDeliveryEvidence,
    MalformedDescriptorInjection,
    UnauthorizedDeviceAccess,
    UnauthorizedConfigurationChanges,
    PrivilegeEscalation,
    AuthenticationBypass,
    ConfigurationExtraction,
    CryptographicKeyExtraction,
    SecurityControlBypass,
)

AUTO_FINISH_DELAY_SECONDS = 10


class TestRunner:

    def __init__(self):

        self.running = False
        self._stop_requested = threading.Event()
        self.last_suite = None
        self.worker_thread: threading.Thread | None = None

        self.dashboard = None

        self.db = TestHistoryDB()

        self.reporter = ReportGenerator()

        self.plugins = {

            "Descriptor Validation": DescriptorTest,

            "Enumeration Validation": EnumerationTest,

            "CDC Validation": CDCValidationTest,

            "HID Validation": HIDValidationTest,

            "Storage Validation": StorageValidationTest,

            "Reconnect Validation": ReconnectValidationTest,

            "Stability Validation": StabilityValidationTest,

            "Endpoint Validation": EndpointValidationTest,

            "Enumeration Stress Test": EnumerationStressTest,

            "Descriptor Robustness Test": DescriptorRobustnessTest,

            "CDC Security Review": CDCSecurityReview,

            "HID Attack Surface Review" : HIDAttackSurfaceReview,

            "Storage Exposure Review" : StorageExposureReview,

            "Serial Communication Validation Test": SerialCommunicationTest,

            DFUEntryEvidence.name: DFUEntryEvidence,
            USBProtocolFuzzing.name: USBProtocolFuzzing,

        }

        for plugin_class in _SECURITY_CASE_PLUGINS:
            self.plugins[plugin_class.name] = plugin_class

    def start(
        self,
        profile,
        device,
        logger,
        progress_callback,
        use_hardware=False,
        pass_callback=None,
        suite_update=None,
        suite_finished=None,
        finished_callback=None,
        phase_callback=None,
    ):

        if self.running:

            logger(
                "[WARN] Test already running"
            )

            return

        self.running = True
        self._stop_requested.clear()
        if profile == SUITE_NAME:
            self.last_suite = None
            selected = dict(device)

            def suite_worker():
                result = None
                logger(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] START RUN: {profile}")
                try:
                    result = ApplicableSuite(self.plugins).run(
                        selected, use_hardware, self._stop_requested,
                        logger, progress_callback, suite_update or (lambda row: None),
                    )
                    completed_at = time.monotonic()
                    if phase_callback:
                        phase_callback("Checks complete; saving history and reports.")
                    try:
                        self.db.save_result(
                            result["started"], selected.get("name", "Unknown Device"),
                            f"{SUITE_NAME} [{result['run_id']}]", result["status"],
                        )
                    except Exception as error:
                        result["report_errors"].append(f"History save failed: {error}")
                        result["status"] = "ERROR"
                        logger(f"[ERROR] History save failed: {error}")
                    self.reporter.export_suite(result, logger)
                    self.last_suite = result
                    if result["status"] == "PASS" and pass_callback:
                        pass_callback()
                    logger(f"[{result['status']}] Suite {result['run_id']} completed.")
                    if phase_callback:
                        phase_callback("Checks complete; finishing automatically after 10 seconds.")
                    self._wait_after_completion(completed_at, logger)
                except Exception as error:
                    logger(f"[ERROR] Suite execution failed: {error}")
                    result = result or {
                        "status": "ERROR", "results": [], "report_errors": [str(error)]
                    }
                    result["status"] = "ERROR"
                    self.last_suite = result
                finally:
                    logger(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] STOP RUN: {profile}")
                    logger("--------------------")
                    self.running = False
                    if suite_finished:
                        suite_finished(result)
                    if finished_callback:
                        finished_callback(result["status"] if result else "ERROR")

            self.worker_thread = threading.Thread(target=suite_worker, daemon=True)
            self.worker_thread.start()
            return

        def worker():

            started = datetime.now().isoformat(timespec="seconds")
            check_log = []

            def log_check(message):
                check_log.append(str(message))
                logger(message)

            logger(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] START TEST: {profile}")
            status = "ERROR"
            try:

                logger(
                    f"[INFO] Starting Profile : {profile}"
                )

                progress_callback(0)

                #
                # Initial Progress
                #

                for i in range(1, 31):

                    if self._stop_requested.is_set():

                        status = "CANCELLED"
                        logger(
                            "[WARN] Test Stopped By User"
                        )

                        progress_callback(0)

                        return

                    progress_callback(i)

                    if self._stop_requested.wait(0.03):
                        status = "CANCELLED"
                        logger("[WARN] Test Stopped By User")
                        progress_callback(0)
                        return

                #
                # Device Validation
                #

                if not device:

                    logger(
                        "[FAIL] No Device Selected"
                    )

                    progress_callback(0)

                    return

                #
                # Load Plugin
                #

                plugin_class = self.plugins.get(
                    profile
                )

                if not plugin_class:

                    logger(
                        f"[FAIL] Unknown Profile : {profile}"
                    )

                    progress_callback(0)

                    return

                plugin = plugin_class()

                logger(
                    f"[INFO] Executing : {plugin.name}"
                )

                #
                # Execute Plugin
                #

                check_started = time.monotonic()
                try:
                    if profile in ("Reconnect Validation", "Stability Validation",
                                   USBProtocolFuzzing.name, MalformedDescriptorInjection.name):
                        result = plugin.execute(
                            device, log_check, use_hardware,
                            cancel_event=self._stop_requested, phase_callback=phase_callback,
                        )
                    else:
                        result = plugin.execute(device, log_check, use_hardware)
                except Exception as error:
                    log_check(f"[ERROR] {type(error).__name__}: {error}")
                    result = {"status": "ERROR", "details": [f"{type(error).__name__}: {error}"]}
                completed_at = time.monotonic()
                if self._stop_requested.is_set():
                    result["status"] = "CANCELLED"
                    logger("[WARN] Test stopped while the plugin was executing.")

                #
                # Final Progress
                #

                for i in range(31, 101):

                    if self._stop_requested.is_set():

                        logger(
                            "[INFO] Stop requested after checks completed; saving the result."
                        )
                        break

                    progress_callback(i)

                    self._stop_requested.wait(0.02)

                if result.get("status") != "CANCELLED":
                    progress_callback(100)

                if phase_callback:
                    phase_callback("Checks complete; saving history and reports.")

                #
                # Save History
                #

                history_errors = []
                try:
                    self.db.save_result(
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        device.get("name", "Unknown Device"), profile,
                        result.get("status", "UNKNOWN"),
                    )
                except Exception as error:
                    history_errors.append(f"History save failed: {error}")
                    logger(f"[ERROR] {history_errors[-1]}")

                #
                # Generate Reports
                #

                report = {
                    "run_id": uuid4().hex,
                    "suite": profile,
                    "started": started,
                    "finished": datetime.now().isoformat(timespec="seconds"),
                    "device": dict(device),
                    "mode": "LIVE HARDWARE + OS METADATA" if use_hardware else "METADATA ONLY (NO LIVE DEVICE I/O)",
                    "status": "ERROR" if history_errors else result.get("status", "ERROR"),
                    "report_errors": history_errors,
                    "results": [{
                        "profile": profile,
                        "status": result.get("status", "ERROR"),
                        "duration": round(completed_at - check_started, 3),
                        "evidence": "See recorded check details and diagnostic log.",
                        "details": list(result.get("details", [])),
                        "log": check_log,
                    }],
                }
                self.reporter.export_suite(report, logger)

                #
                # Final Status
                #

                status = report["status"]
                if status == "PASS":

                    if pass_callback:

                        pass_callback()

                    logger(
                        "[PASS] Test Completed Successfully"
                    )

                else:

                    logger(f"[{status}] Test completed: {status}")

                if phase_callback:
                    phase_callback("Checks complete; finishing automatically after 10 seconds.")
                self._wait_after_completion(completed_at, logger)

            except Exception as ex:

                logger(
                    f"[FAIL] {str(ex)}"
                )

            finally:

                logger(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] STOP TEST: {profile}")
                logger("--------------------")
                self.running = False
                if finished_callback:
                    finished_callback(status)

        self.worker_thread = threading.Thread(
            target=worker,
            daemon=True
        )
        self.worker_thread.start()

    def _wait_after_completion(self, completed_at, logger):
        remaining = max(0, AUTO_FINISH_DELAY_SECONDS - (time.monotonic() - completed_at))
        if remaining and not self._stop_requested.is_set():
            logger("[INFO] Checks complete; finishing automatically after 10 seconds.")
            self._stop_requested.wait(remaining)

    def stop(self):

        self._stop_requested.set()

        print(
            "[INFO] Stop Requested"
        )