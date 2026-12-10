"""smartd device-health alerts belong to hardware, not the kernel.

smartd reports the NVMe Error Information Log counter on behalf of the drive.
The line names ``/dev/nvme0``, but nothing in it faults the kernel; with
``0 new`` entries it is accounting, not a component defect. The cluster used
to be routed to Canonical and staged as a Launchpad ticket.
"""
import unittest

from sentinels import classify


NVME_COUNT = (
    "Device: /dev/nvme0, NVMe error count increased from 1069 to 1071 "
    "(0 new, 2 ignored, 0 unknown)"
)
NVME_TIMEOUT = (
    "nvme nvme0: I/O tag 27 (001b) QID 3 timeout, completion polled"
)


class RoutingTests(unittest.TestCase):
    def test_smartd_unit_is_hardware(self):
        for unit in ("smartmontools.service", "smartmontools", "smartd"):
            self.assertEqual(
                classify.vendor_for(unit, NVME_COUNT), "hardware", unit)

    def test_kernel_nvme_messages_still_reach_the_kernel(self):
        self.assertEqual(
            classify.vendor_for("ident:kernel", NVME_TIMEOUT),
            "canonical-kernel")
        self.assertEqual(
            classify.vendor_for(
                "kernel: BUG: unable to handle page fault"),
            "canonical-kernel")


class BenignTests(unittest.TestCase):
    def test_zero_new_entries_are_not_ticketworthy(self):
        signature = classify.signature(NVME_COUNT)
        self.assertFalse(
            classify.ticketworthy(signature, "event", "error", 13))

    def test_new_entries_still_reach_the_ticket_gate(self):
        signature = classify.signature(NVME_COUNT.replace("0 new", "1 new"))
        self.assertTrue(
            classify.ticketworthy(signature, "event", "error", 13))

    def test_kernel_timeout_stays_ticketworthy(self):
        signature = classify.signature(NVME_TIMEOUT)
        self.assertTrue(
            classify.ticketworthy(signature, "event", "error", 5))


if __name__ == "__main__":
    unittest.main()
