"""Synthetic reports only. No process, filesystem or network sampling."""
import unittest

from mini_scanner import scanner_menus as menus
from mini_scanner.scans import BUILTINS, Finding, Progress, Result


METRICS = {
    "botnet": dict(seconds=1.5, public_connections=15, public_processes=2, broad_peers=0,
                   feed_matches=0, indicators=104, sources={"feodo": 4, "et": 101}),
    "behavior": dict(seconds=1.5, busy_cpu=2, gpu_state="sampled", gpu_percent=94, gpu_processes=2),
    "bandwidth": dict(seconds=1.5, sent_bps=1024, received_bps=8000, steady_upload=False, proxy_processes=1),
    "scripts": dict(bytes=3072, actionable=0),
    "persistence": dict(bytes=4096, actionable=0, locations=2, entries=27),
    "verification": dict(receipts=10, absent=10, returned=0, changed=0, observed=0, dropped=0),
}


def menu(key, state="clear", rows=(), *, complete=True, **changes):
    scanner = next(scanner for scanner in BUILTINS if scanner.key == key)
    facts = dict(METRICS[key], checked=10, matches=0, gaps=0, kind=key) if complete else {}
    facts.update(changes)
    result = Result(state, "PRIVATE", list(rows), facts)
    return menus.menu_for(scanner, Progress(key, state, 100, 100, "PRIVATE", result))


class GuardMenuTests(unittest.TestCase):
    def test_each_complete_report_has_scoped_counters_and_reveals(self):
        questions = set()
        for key in METRICS:
            with self.subTest(key=key):
                view = menu(key)
                self.assertEqual(view.tone, menus.GOOD)
                self.assertNotIn("PRIVATE", view.text())
                self.assertIn("Coverage gaps", view.text())
                self.assertTrue(view.sections[0].note)
                self.assertTrue(view.reveals)
                self.assertEqual([r.value for r in view.sections[0].rows], ["10", "0", "0"])
                questions.add(view.question)
        self.assertEqual(len(questions), 6)

    def test_unavailable_counters_and_partial_activity_are_never_green(self):
        for key in METRICS:
            with self.subTest(key=key):
                for kwargs in (dict(complete=False), dict(gaps=1), dict(checked=False),
                               dict(matches=-1), dict(matches="PRIVATE"), dict(gaps=None)):
                    view = menu(key, **kwargs)
                    self.assertEqual(view.tone, menus.WARN)
                    self.assertNotIn("PRIVATE", view.text())
                self.assertNotEqual(menu(key, "limited").tone, menus.GOOD)
                self.assertNotEqual(menu(key, checked=0).tone, menus.GOOD)

    def test_review_stays_visible_without_exporting_raw_evidence(self):
        sample = Finding("PRIVATE", "PRIVATE", path="PRIVATE", actionable=False, tripwire=True)
        for key in METRICS:
            with self.subTest(key=key):
                result = menu(key, "review", [sample], matches=5, gaps=1, details=["PRIVATE"])
                self.assertEqual(result.findings, 1)
                self.assertIn("5 to review", result.headline)
                self.assertIn("Review findings", result.text())
                self.assertIn("incomplete", result.summary)
                self.assertNotIn("PRIVATE", result.text())
                self.assertEqual(result.tone, menus.BAD)

    def test_each_guard_dialog_opens_local_review_for_retained_findings(self):
        import os
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication, QWidget
        from mini_scanner.scanner_view import ScannerDialog

        app = QApplication.instance() or QApplication([])
        owner = QWidget()
        try:
            for scanner in (item for item in BUILTINS if item.key in METRICS):
                with self.subTest(key=scanner.key):
                    report = dict(METRICS[scanner.key], kind=scanner.key, checked=10, matches=1, gaps=0)
                    finding = Finding("PRIVATE", "PRIVATE", actionable=False)
                    result = Result("review", "PRIVATE", [finding], report)
                    dialog = ScannerDialog(owner, scanner, Progress(scanner.key, "review", 100, 100, "", result))
                    self.assertNotIn("PRIVATE", dialog.menu.text())
                    self.assertIn("1 to review", dialog.headline.text())
                    self.assertTrue(dialog.review.isEnabled())
                    dialog.review.click()
                    self.assertTrue(dialog.review_requested)
                    dialog.deleteLater()
        finally:
            owner.deleteLater()
            app.processEvents()

    def test_botnet_indicators_and_expired_list(self):
        view = menu("botnet", sources={"feodo": 5, "et": "expired"})
        self.assertEqual(view.tone, menus.WARN)
        self.assertIn("Feodo Tracker · 5 addresses", view.text())
        self.assertIn("Emerging Threats · Expired", view.text())
        self.assertIn("Address contact alone", view.text())
        view = menu("botnet", sources={"feodo": "PRIVATE"}, indicators=0)
        self.assertNotIn("PRIVATE", view.text())
        self.assertIn("Emerging Threats · Unavailable", view.text())
        self.assertNotEqual(view.tone, menus.GOOD)
        self.assertNotEqual(menu("botnet", feed_matches=1).tone, menus.GOOD)

    def test_bandwidth_is_device_wide_with_bytes_per_second(self):
        view = menu("bandwidth")
        self.assertIn("Device upload · 1,024 B/s", view.text())
        self.assertIn("Device download · 8,000 B/s", view.text())
        self.assertIn("entire device", view.text())
        limited = menu("bandwidth", sent_bps=None)
        self.assertEqual(limited.tone, menus.WARN)
        self.assertIn("Sustained device upload · Unavailable", limited.text())

    def test_gpu_percentage_requires_a_real_reading(self):
        self.assertIn("94%", menu("behavior").text())
        for state in ("unavailable", "partial", ["PRIVATE"]):
            view = menu("behavior", gpu_state=state, gpu_percent=None)
            self.assertNotIn("PRIVATE", view.text())
            self.assertNotIn("0%", view.text())
            self.assertEqual(view.tone, menus.WARN)
        self.assertEqual(menu("behavior", gpu_percent=999).tone, menus.WARN)
        self.assertIn("NVIDIA visibility · Partial", menu("behavior", gpu_state="partial").text())

    def test_static_checks_distinguish_inventory_and_review(self):
        self.assertIn("Downloads and Desktop", menu("scripts").text())
        self.assertIn("Directory entries considered · 27", menu("persistence").text())
        self.assertEqual(menu("scripts", checked=0, bytes=0).tone, menus.NEUTRAL)
        self.assertEqual(menu("persistence", locations=0).tone, menus.WARN)

    def test_empty_history_is_idle_and_failed_history_warns(self):
        idle = menu("verification", "limited", complete=False, receipts=0, gaps=0)
        self.assertEqual((idle.tone, idle.headline), (menus.NEUTRAL, "No completed actions to verify yet"))
        unavailable = menu("verification", "limited", complete=False, receipts=0, gaps=1)
        self.assertEqual(unavailable.tone, menus.WARN)
        self.assertNotEqual(unavailable.headline, idle.headline)
        view = menu("verification", "review", [Finding("PRIVATE", "PRIVATE", actionable=False)],
                    absent=9, matches=1, changed=1)
        self.assertIn("read-only", view.summary)
        self.assertIn("Different file at the same path · 1", view.text())
        self.assertEqual(menu("verification", returned=1).tone, menus.WARN)


if __name__ == "__main__":
    unittest.main()
