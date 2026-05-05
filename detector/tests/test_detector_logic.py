import unittest
from datetime import datetime, timedelta, timezone

from detector import detector as det


class DetectorLogicTests(unittest.TestCase):
    def setUp(self):
        self._orig_query_search_agg = det.query_search_agg
        self._orig_query_opensearch = det.query_opensearch
        self._orig_query_single_agg = det.query_single_agg
        self._orig_now = det._utc_now
        self.now = datetime(2026, 5, 5, 12, 0, 0, tzinfo=timezone.utc)
        det._utc_now = lambda: self.now

        self.rules = {
            "BRUTE_FORCE_001": {
                "name": "Brute-Force Attack Detection",
                "severity": "high",
                "description": "bf",
                "index_pattern": "auth-logs-*",
                "window_seconds": 120,
                "failure_threshold": 5,
                "cooldown_seconds": 300,
                "entity_fields": ["source_ip", "user"],
            },
            "ABNORMAL_TIME_001": {
                "name": "Abnormal Access Time Detection",
                "severity": "medium",
                "description": "off hours",
                "index_pattern": "auth-logs-*",
                "window_seconds": 900,
                "detection_style": "off_hours_band",
                "off_hours_start_hour": 0,
                "off_hours_end_hour": 6,
                "cooldown_seconds": 900,
                "entity_fields": ["user", "source_ip"],
            },
            "DEVICE_INACTIVITY_001": {
                "name": "Device Inactivity Detection",
                "severity": "high",
                "description": "inactive",
                "index_pattern": "device-logs-*",
                "inactivity_threshold_seconds": 120,
                "search_window_seconds": 3600,
                "cooldown_seconds": 900,
                "entity_fields": ["device_id"],
            },
        }

    def tearDown(self):
        det.query_search_agg = self._orig_query_search_agg
        det.query_opensearch = self._orig_query_opensearch
        det.query_single_agg = self._orig_query_single_agg
        det._utc_now = self._orig_now

    def test_detect_brute_force_deterministic(self):
        det.query_search_agg = lambda *_args, **_kwargs: {
            "by_ip": {
                "buckets": [
                    {
                        "key": "10.0.1.10",
                        "by_user": {"buckets": [{"key": "operator1", "doc_count": 7}]},
                    }
                ]
            }
        }
        det.query_opensearch = lambda *_args, **_kwargs: [
            {"timestamp": self.now.isoformat()}
            for _ in range(7)
        ]
        alerts = det.detect_brute_force(self.rules)
        self.assertEqual(1, len(alerts))
        self.assertEqual("BRUTE_FORCE_001", alerts[0]["rule_id"])
        self.assertEqual("operator1", alerts[0]["user"])
        self.assertEqual("10.0.1.10", alerts[0]["source_ip"])
        self.assertEqual(7, alerts[0]["event_count"])

    def test_detect_abnormal_time_access_deterministic(self):
        det.query_opensearch = lambda *_args, **_kwargs: [
            {
                "timestamp": self.now.replace(hour=1).isoformat(),
                "user": "admin",
                "source_ip": "10.0.1.10",
                "device": "hmi-01",
                "success": True,
            },
            {
                "timestamp": self.now.replace(hour=10).isoformat(),
                "user": "admin",
                "source_ip": "10.0.1.10",
                "device": "hmi-01",
                "success": True,
            },
        ]
        alerts = det.detect_abnormal_time_access(self.rules)
        self.assertEqual(1, len(alerts))
        self.assertEqual("ABNORMAL_TIME_001", alerts[0]["rule_id"])
        self.assertEqual(1, alerts[0]["event_hour"])

    def test_detect_device_inactivity_deterministic(self):
        inactive_ms = int((self.now - timedelta(minutes=10)).timestamp() * 1000)
        active_ms = int((self.now - timedelta(seconds=30)).timestamp() * 1000)
        det.query_search_agg = lambda *_args, **_kwargs: {
            "devices": {
                "buckets": [
                    {"key": "plc-01", "last_seen": {"value": inactive_ms}},
                    {"key": "hmi-01", "last_seen": {"value": active_ms}},
                ]
            }
        }
        alerts = det.detect_device_inactivity(self.rules)
        self.assertEqual(1, len(alerts))
        self.assertEqual("DEVICE_INACTIVITY_001", alerts[0]["rule_id"])
        self.assertEqual("plc-01", alerts[0]["device_id"])

    def test_dedup_cooldown_behavior(self):
        alert = {"rule_id": "BRUTE_FORCE_001", "user": "operator1", "source_ip": "10.0.1.10"}
        # Existing alert found within cooldown
        det.query_opensearch = lambda *_args, **_kwargs: [{"rule_id": "BRUTE_FORCE_001"}]
        self.assertTrue(det.check_duplicate_alert(alert, self.rules))
        # No recent existing alert
        det.query_opensearch = lambda *_args, **_kwargs: []
        self.assertFalse(det.check_duplicate_alert(alert, self.rules))

    def test_threat_intel_enrichment_boosts_severity(self):
        intel = {
            "deny": {"source_ips": {"203.0.113.10"}, "users": set(), "device_ids": set()},
            "allow": {"source_ips": set(), "users": set(), "device_ids": set()},
        }
        alert = {
            "severity": "medium",
            "source_ip": "203.0.113.10",
            "reason": "Detected repeated failed logins",
        }
        det.attach_threat_intel_fields(alert, intel)
        self.assertTrue(alert.get("threat_intel_match"))
        self.assertIn("deny:source_ip", alert.get("threat_intel_tags", []))
        self.assertEqual("high", alert.get("severity"))
        self.assertIn("Threat intel deny-list match", alert.get("reason", ""))


if __name__ == "__main__":
    unittest.main()
