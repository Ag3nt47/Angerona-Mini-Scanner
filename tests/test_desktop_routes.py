"""Offscreen desktop controls. Never launch real scans, installations or messaging."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QMessageBox, QPushButton

from mini_scanner import patch_panel, patches, project_scans, scans, ui


class DesktopRoutes(unittest.TestCase):
    def setUp(self):
        self.app = QApplication.instance() or QApplication([])
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        for target in (patch.object(ui.MiniWindow, "_check_updates"),
                       patch.object(ui.AppUpdates, "automatic", return_value=None),
                       patch.object(ui.AppUpdates, "schedule", return_value=False)):
            target.start()
            self.addCleanup(target.stop)
        self.window = ui.MiniWindow(self.root)
        self.addCleanup(self.window.deleteLater)
        self.addCleanup(self.window.close)

    def test_minimum_window_fits_sidebar_and_scan_controls_with_real_theme(self):
        window = self.window
        window.setStyleSheet(ui.stylesheet())
        window.resize(900, 640)
        window.show()
        self.app.processEvents()
        window.centralWidget().layout().activate()
        brand = window.findChild(QLabel, "Brand")
        for control in (brand, window.watch.enabled, window.scan_schedule.button):
            self.assertTrue(control.isVisible())
            self.assertGreaterEqual(control.width(), control.minimumSizeHint().width(), control.text())
        self.assertLess(window.watch.enabled.geometry().right(), window.watch.status.geometry().left())
        self.assertEqual(window.width(), 900)
        # Some Windows font configurations require 168 pixels for the wordmark.
        brand.setStyleSheet("font-size: 29px; letter-spacing: 4px;")
        self.app.processEvents()
        window.centralWidget().layout().activate()
        self.assertGreaterEqual(brand.width(), brand.minimumSizeHint().width())
        self.assertEqual(window.width(), 900)

    def test_navigation_and_patch_preview_decline(self):
        window = self.window
        panel = window.patch_panel
        offered = patches.Patch("fixture", "Test update", "1", "2", "Test provider")
        with patch.object(patch_panel, "discover", return_value=[offered]) as discover, \
                patch.object(patch_panel, "install_patch") as install, patch.object(patch_panel, "QTimer"), \
                patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.No) as confirm:
            for i in (1, 2, 3, 0, 3):
                window.nav[i].click()
                self.assertEqual(window.stack.currentIndex(), i)
                self.assertEqual([n for n, button in enumerate(window.nav) if button.isChecked()], [i])
            panel.future.result(timeout=2)
            panel.poll()
            discover.assert_called_once()
            self.assertFalse(panel.approve.isEnabled())
            panel.items.setCurrentRow(0)
            self.assertIn("Test provider", panel.details.toPlainText())
            panel.approve.click()
            confirm.assert_called_once()
            install.assert_not_called()
            panel.log.click()
            self.assertIn("No patch installations", panel.details.toPlainText())

    def test_all_add_tool_choices_require_preview_and_review_disables_ineligible_actions(self):
        dialog = ui.AddToolDialog(self.window)
        self.assertEqual(dialog.kind.count(), len(ui.CURATED) + 2)
        for index in range(dialog.kind.count()):
            dialog.kind.setCurrentIndex(index)
            self.assertFalse(dialog.install.isEnabled())
            self.assertEqual(dialog.repository.isReadOnly(), dialog.kind.currentData() != "pack")
            self.assertTrue(dialog.detail.toPlainText())
        item = scans.Finding("Test", "Synthetic record", actionable=False)
        review = ui.ReviewDialog(self.window, "Test", [("miner", "Miner", item)])
        for button in ("Kill process", "Block miner", "Isolate file", "Delete file", "Kill / remove all…"):
            self.assertFalse(review.buttons[button].isEnabled())
        review.buttons["Suggest patch"].click()
        self.assertIn("Patch guidance", review.detail.toPlainText())

    def test_update_preference_and_scan_input_write_failures_are_visible(self):
        window = self.window
        window.auto_install.click()
        self.assertFalse(window._automatic_updates())
        with patch.object(ui, "write_json", side_effect=OSError("disk full")):
            window.auto_install.click()
            self.assertTrue(window.auto_install.isChecked())
            self.assertFalse(window._automatic_updates())
            self.assertIn("session only", window.tool_summary.text())
            with patch.object(QDialog, "exec", return_value=QDialog.DialogCode.Accepted):
                window._scan_inputs()
            self.assertIn("Could not save scan inputs", window.tool_summary.text())

    def test_scan_input_browse_save_and_clear(self):
        paths = [self.root / "package-lock.json", self.root / "test.evtx"]
        for path in paths:
            path.touch()

        def click_dialog_buttons(dialog, title):
            selected = [b for b in dialog.findChildren(QPushButton) if b.text() == title]
            self.assertEqual(len(selected), 2)
            for button in selected:
                button.click()
            return QDialog.DialogCode.Accepted

        with patch.object(ui.QFileDialog, "getOpenFileName", side_effect=[(str(p), "") for p in paths]), \
                patch.object(QDialog, "exec", lambda dlg: click_dialog_buttons(dlg, "Browse")):
            self.window._scan_inputs()
        self.assertEqual(project_scans.inputs(self.root), {"osv": str(paths[0]), "hayabusa": str(paths[1])})
        with patch.object(QDialog, "exec", lambda dlg: click_dialog_buttons(dlg, "Clear")):
            self.window._scan_inputs()
        self.assertEqual(project_scans.inputs(self.root), {})

    def test_signal_summary_redacts_details_and_never_sends_automatically(self):
        window = self.window
        with patch.object(window.bridge, "send") as send, patch.object(window.bridge.process, "start") as start:
            window.connect_button.click()
            self.assertIn("international format", window.signal_status.text())
            self.assertFalse(window.send.isEnabled())
            start.assert_not_called()
            window._compose_summary()
            self.assertEqual(window.compose.toPlainText(), "")
            window.started = True
            finding = scans.Finding("sensitive title", "sensitive details", path="/private/example", pid=12345)
            result = scans.Result("review", "sensitive summary", [finding])
            window.last["miner"] = scans.Progress("miner", "review", 100, 100, "secret", result)
            window._compose_summary()
            text = window.compose.toPlainText()
            self.assertIn("1 to review", text)
            for value in ("sensitive", "/private", "12345", "secret"):
                self.assertNotIn(value, text)
            send.assert_not_called()

    def test_scan_stop_and_restart_controls(self):
        window = self.window
        with patch.object(window.workers, "submit") as submit, patch.object(window, "close") as close:
            window.go.click()
            submit.assert_called_once()
            self.assertTrue(window.scanning)
            self.assertFalse(window.go.isEnabled())
            window._restart_update()
            close.assert_not_called()
            window.cancel.click()
            self.assertTrue(window.stop.is_set())
            window._scan_complete((window.batch.progress, ""))
            self.assertTrue(window.go.isEnabled())
            self.assertFalse(window.scanning)
            self.assertEqual(window.hero_headline.text(), "Scan stopped")
