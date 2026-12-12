from plugins.base import TestPlugin
from core.reconnect_cycles import run_reconnect_cycles


class ReconnectValidationTest(TestPlugin):
    name = "Reconnect Validation"

    def execute(self, device, logger, use_hardware=False, cancel_event=None, phase_callback=None):
        return run_reconnect_cycles(device, logger, use_hardware, cancel_event, phase_callback)
