"""Low-level triage, grouping and precise ticket naming."""
import unittest

from sentinels import classify, lowlevel, raise_ticket


class VerdictTests(unittest.TestCase):
    def test_boot_banners_are_expected(self):
        for text in (
            "MCE: In-kernel MCE decoding enabled.",
            "EDAC MC: Ver: 3.0.0",
            "Starting ras-mc-ctl.service - Initialize EDAC v3.0.0 Drivers For Machine Hardware...",
            "simple-framebuffer simple-framebuffer.0: [drm] Registered 1 planes with drm panic",
            "r8169 0000:05:00.0 eth0: RTL8125A, 24:4b:fe:57:8b:e0, XID 609, IRQ 103",
            "Errors from xkbcomp are not fatal to the X server",
            "qa-pstore-export.service: Starting",
        ):
            self.assertEqual(lowlevel.verdict_for("kernel.hardware", text), "expected",
                             text)

    def test_real_low_level_failures_are_actionable(self):
        for text in (
            "EXT4-fs error (device sdc1): ext4_mb_generate_buddy: group 1 inconsistent",
            "SQLite error: database disk image is malformed (errno: Bad file descriptor)",
            "faultlab-crashd.service: Failed at step EXEC spawning /missing: No such file",
            "nvme nvme0: I/O tag 48 QID 3 timeout, completion polled",
            "kernel: [drm:nv_drm_master_set [nvidia_drm]] *ERROR* Failed to grab modeset ownership",
        ):
            self.assertEqual(lowlevel.verdict_for("kernel.hardware", text),
                             "actionable", text)

    def test_input_lag_is_benign_unless_long(self):
        short = ("(EE) event2  - Logitech Wireless Keyboard: client bug: "
                 "event processing lagging behind by 31ms")
        long = short.replace("31ms", "5960ms")
        self.assertEqual(lowlevel.verdict_for("kernel.oops", short), "benign")
        self.assertEqual(lowlevel.verdict_for("kernel.oops", long), "needs-evidence")

    def test_ticketable_blocks_expected_and_benign(self):
        def issue(rule, detail):
            return {"rows": [{"rule": rule, "detail": detail,
                              "severity": "critical"}]}
        self.assertFalse(lowlevel.ticketable(
            issue("kernel.hardware", "EDAC MC: Ver: 3.0.0")))
        self.assertFalse(lowlevel.ticketable(
            issue("journal.critical", "Errors from xkbcomp are not fatal")))
        self.assertTrue(lowlevel.ticketable(
            issue("kernel.hardware", "EXT4-fs error on sdc1")))


class ClassifierTests(unittest.TestCase):
    def test_boot_banners_are_not_critical(self):
        for text in (
            "MCE: In-kernel MCE decoding enabled.",
            "EDAC MC: Ver: 3.0.0",
            "simple-framebuffer simple-framebuffer.0: [drm] Registered 1 planes with drm panic",
            "r8169 0000:05:00.0 eth0: RTL8125A, <mac>, XID 609, IRQ 103",
            "Errors from xkbcomp are not fatal to the X server",
            "(EE) event2  - Keyboard: client bug: event processing lagging behind by 23ms",
        ):
            self.assertEqual(classify.classify(text), "noise", text)

    def test_real_records_stay_critical(self):
        for text in (
            "EDAC MC0: 1 CE memory read error on CPU_SrcID#0",
            "MCE: [Hardware Error]: Machine check events logged",
            "NVRM: Xid (PCI:0000:01:00): 79",
            "kernel panic - not syncing: Fatal exception",
        ):
            self.assertEqual(classify.classify(text), "critical", text)


class RoutingTests(unittest.TestCase):
    def test_realtek_xid_is_not_routed_to_nvidia(self):
        text = ("r8169 0000:05:00.0 eth0: RTL8125A, <mac>, "
                "XID 609, IRQ 103")
        self.assertEqual(classify.vendor_for("ident:kernel", text),
                         "canonical-kernel")
        self.assertEqual(classify.classify(text), "noise")

    def test_nvidia_xid_still_routes_to_nvidia(self):
        text = "NVRM: Xid (PCI:0000:0a:00): 79, pid=1, name=gnome-shell"
        self.assertEqual(classify.vendor_for("ident:kernel", text), "nvidia")


class GroupingTests(unittest.TestCase):
    def test_volatile_values_do_not_split_groups(self):
        left = "r8169 0000:05:00.0 eth0: RTL8125A, <mac>, XID 609, IRQ 102"
        right = "r8169 0000:05:00.0 eth0: RTL8125A, <mac>, XID 609, IRQ 112"
        self.assertEqual(classify.group_signature(left),
                         classify.group_signature(right))

    def test_error_codes_are_not_masked(self):
        text = "hidpp_root_get_protocol_version: received protocol error 0x08"
        self.assertIn("0x08", classify.group_signature(text))
        self.assertNotIn("0xADDR", classify.group_signature(text))


class TitleTests(unittest.TestCase):
    def _event(self, message):
        return {
            "key": "k", "vendor": "canonical-kernel",
            "signature": message, "display": message,
            "kind": "event", "count": 1,
            "first": "2026-12-02T00:00:00Z", "last": "2026-12-02T00:00:00Z",
            "rows": [{"message": message, "severity": "critical"}],
        }

    def test_component_and_error_are_in_the_title(self):
        issue = self._event(
            "r8169 0000:05:00.0 eth0: RTL8125A, <mac>, XID 609, IRQ 103")
        title = classify.ticket_title(issue)
        self.assertIn("linux (Ubuntu)", title)
        self.assertIn("r8169 RTL8125A", title)
        self.assertIn("XID 609", title)
        self.assertNotIn("IRQ", title)

    def test_nohz_title_keeps_handler(self):
        issue = self._event(
            "NOHZ tick-stop error: local softirq work is pending, handler #200!!!")
        title = classify.ticket_title(issue)
        self.assertIn("NOHZ tick-stop error", title)
        self.assertIn("#200", title)

    def test_boot_title_names_the_stop(self):
        issue = {
            "key": "k", "vendor": "local",
            "signature": "boot.unclean: boot: boot 657a97ec ended without systemd-shutdown",
            "display": "boot.unclean: boot: boot 657a97ec ended without systemd-shutdown "
                       "(nvidia/drm faults=1); last message: nothing",
            "kind": "finding", "count": 1,
            "first": "2026-12-01T09:48:37Z", "last": "2026-12-01T09:48:37Z",
            "rows": [{"rule": "boot.unclean", "subject": "boot",
                      "detail": "boot 657a97ec ended without systemd-shutdown",
                      "severity": "critical"}],
        }
        title = classify.ticket_title(issue)
        self.assertIn("silent stop on boot 657a97ec", title)

    def test_directory_name_includes_component_and_error(self):
        issue = self._event(
            "r8169 0000:05:00.0 eth0: RTL8125A, <mac>, XID 609, IRQ 103")
        name = raise_ticket._dir_name({"title": "fallback"}, issue)
        self.assertTrue(name.startswith("canonical-kernel-linux-ubuntu-r8169"), name)
        self.assertIn("xid-609", name)


if __name__ == "__main__":
    unittest.main()
