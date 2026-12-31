import unittest

from history import PacketHistory


class HistoryTests(unittest.TestCase):
    def test_keeps_latest_in_order(self):
        history = PacketHistory(2)
        self.assertEqual(history.snapshot(), [])
        for address in ["192.0.2.1", "192.0.2.2", "192.0.2.3"]:
            history.record(address, "192.0.2.4")
        self.assertEqual([row["Source IP"] for row in history.snapshot()], ["192.0.2.2", "192.0.2.3"])

    def test_snapshot_is_independent(self):
        history = PacketHistory()
        history.record("192.0.2.1", "192.0.2.2")
        history.snapshot()[0]["Destination IP"] = "changed"
        self.assertEqual(history.snapshot()[0]["Destination IP"], "192.0.2.2")
