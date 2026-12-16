import json
import unittest
from datetime import timedelta

from dashboard import HERE, correlate, read_json, render, utc


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.auth = read_json(HERE / "sample-ssh.json")
        self.net = read_json(HERE / "sample-traffic.json")
        self.assets = read_json(HERE / "sample-assets.json")

    def cases(self, seconds=15):
        return correlate(self.auth, self.net, self.assets, seconds)["cases"]

    def test_training_incident(self):
        high, medium = self.cases()
        self.assertEqual((high["id"], high["lag"], high["accepted"]), ("SSH-008", 18, 9))
        self.assertEqual((high["matches"], len(high["timeline"])), (6, 12))
        self.assertEqual([e["ref"] for e in high["timeline"] if e["type"] == "network"],
                         [1, 6, 11, 21, 26, 31])
        self.assertEqual(high["timeline"][-2]["banner"], 34)
        self.assertEqual((medium["matches"], medium["accepted"]), (0, None))
        self.assertEqual(medium["priority"], "medium")
        self.assertTrue(medium["after_capture"])
        self.assertFalse(high["after_capture"])

    def test_different_server_address(self):
        self.assets["jump-01"] = "10.20.0.19"
        self.assertEqual(self.cases()[0]["matches"], 0)
        self.assets.clear()
        self.assertIsNone(self.cases()[0]["target"])

    def test_require_all_endpoint_fields_and_initial_syn(self):
        first = self.net["flows"][0]
        for field, value in [("sport", 9), ("dport", 80), ("src", "192.0.2.1"),
                             ("initial_syn", False), ("protocol", "UDP")]:
            with self.subTest(field=field):
                self.net["flows"][0] = dict(first, **{field: value})
                self.assertEqual(self.cases()[0]["matches"], 5)

    def test_time_boundary_and_future_flow(self):
        self.assertEqual(self.cases(2)[0]["matches"], 6)
        self.assertEqual(self.cases(1)[0]["matches"], 0)
        first = self.net["flows"][0]
        first["first"] = (utc(first["first"]) + timedelta(seconds=3)).isoformat()
        self.assertEqual(self.cases()[0]["matches"], 5)

    def test_no_success_keeps_medium_even_with_matching_traffic(self):
        self.auth["alerts"][0]["accepted_line"] = None
        case = self.cases()[0]
        self.assertEqual((case["matches"], case["priority"]), (5, "medium"))

    def test_nearest_preceding_flow(self):
        first = self.net["flows"][0]
        later = (utc(first["first"]) + timedelta(seconds=1)).isoformat()
        self.net["flows"].append(dict(first, first=later, first_frame=99))
        self.assertEqual(self.cases()[0]["timeline"][0]["ref"], 99)

    def test_mismatched_line_rejected(self):
        self.auth["alerts"][0]["accepted_line"] = 2
        with self.assertRaises(ValueError):
            self.cases()

    def test_duplicate_rows_rejected(self):
        self.auth["events"].append(self.auth["events"][0])
        with self.assertRaises(ValueError):
            self.cases()

    def test_unrecognized_schema(self):
        self.net["schema"] = "traffic.v2"
        with self.assertRaises(ValueError):
            self.cases()

    def test_empty_queue(self):
        self.auth["alerts"] = []
        self.assertEqual(self.cases(), [])

    def test_escaped_inline_data(self):
        value = "</script><script>alert(1)</script>"
        html = render({"value": value})
        self.assertNotIn(value, html)
        encoded = html.split('type="application/json">')[1].split("</script>")[0]
        self.assertEqual(json.loads(encoded)["value"], value)

    def test_require_offsets(self):
        with self.assertRaises(ValueError):
            utc("2026-10-14T09:00:00")
