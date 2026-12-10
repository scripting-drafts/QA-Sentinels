"""Release-scoped expectations: behaviour that is normal is not a bug.

Resolute (26.04) and Stonking (26.10) ship ufw enabled over a default-deny INPUT
policy, so the router's IGMP queries, mDNS and SSDP traffic appear as
``[UFW BLOCK]`` lines in the journal. Those are firewall verdicts, not component
faults, and must never become tickets on those series.
"""
import unittest

from sentinels import classify


IGMP_BLOCK = (
    "[UFW BLOCK] IN=wlp4s0 OUT= MAC=aa:bb:cc:dd:ee:ff:08:00 SRC=192.168.1.1 "
    "DST=224.0.0.1 LEN=32 TOS=0x00 PREC=0x00 TTL=1 ID=0 DF PROTO=2"
)
SSDP_BLOCK = (
    "[UFW BLOCK] IN=wlp4s0 OUT= MAC=aa:bb:cc:dd:ee:ff:08:00 SRC=192.168.1.5 "
    "DST=239.255.255.250 LEN=2310 TOS=0x00 PREC=0x00 TTL=64 ID=5862 PROTO=UDP "
    "SPT=3702 DPT=59911 LEN=2290"
)


class ReleaseResolutionTests(unittest.TestCase):
    def test_series_and_codename_resolve_to_one_key(self):
        for release in ("26.04", "26.04.1", "resolute", "Resolute", (26, 4)):
            self.assertEqual(
                classify.release_codename(release), "resolute", release)

    def test_unknown_release_resolves_to_empty(self):
        for release in ("", "unknown", "pastel", (99, 9)):
            self.assertEqual(classify.release_codename(release), "", release)

    def test_known_series_without_an_expectation_still_resolves(self):
        self.assertEqual(classify.release_codename("24.04"), "noble")
        self.assertEqual(classify.expected_on_release(IGMP_BLOCK, "noble"), "")


class NetfilterDecisionTests(unittest.TestCase):
    def test_discovery_drops_are_expected_on_resolute_and_stonking(self):
        for release in ("26.04", "resolute", "26.10", "stonking"):
            for signature in (IGMP_BLOCK, SSDP_BLOCK):
                self.assertFalse(
                    classify.ticketworthy(
                        signature, "event", "critical", 100, release=release),
                    f"{release}: {signature[:40]}",
                )

    def test_expected_on_release_names_the_codename(self):
        self.assertEqual(
            classify.expected_on_release(IGMP_BLOCK, release="26.04"),
            "resolute")
        self.assertEqual(
            classify.expected_on_release(IGMP_BLOCK, release="26.10"),
            "stonking")

    def test_other_series_still_report(self):
        for release in ("22.04", "jammy", "24.04", "noble"):
            self.assertTrue(
                classify.ticketworthy(
                    IGMP_BLOCK, "event", "critical", 100, release=release),
                release)

    def test_unrelated_faults_are_unaffected(self):
        for release in ("26.04", "stonking"):
            self.assertTrue(classify.ticketworthy(
                "NVRM: Xid (PCI:0000:0a:00): 32, pid=25132", "correlation",
                "warning", 3, release=release))
            self.assertTrue(classify.ticketworthy(
                "nvme nvme0: I/O tag 27 (001b) QID 3 timeout, completion polled",
                "event", "error", 5, release=release))

    def test_ufw_allow_is_treated_the_same_way(self):
        allowed = (
            "[UFW ALLOW] IN=wlp4s0 OUT= MAC=aa:bb:cc:dd:ee:ff:08:00 "
            "SRC=192.168.1.1 DST=224.0.0.1 LEN=32 PROTO=2"
        )
        self.assertFalse(classify.ticketworthy(
            allowed, "event", "critical", 50, release="26.04"))


if __name__ == "__main__":
    unittest.main()
