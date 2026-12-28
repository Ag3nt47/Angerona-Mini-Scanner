"""Offline observations only. No live processes, sockets, drivers or downloads."""
from contextlib import ExitStack
from dataclasses import asdict
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import threading
import unittest
from unittest.mock import Mock, patch

from mini_scanner import activity_checks as checks, scans


def progress(*_):
    pass


class _Clock:
    def __init__(self):
        self.now = 10.0
        self.stopped = False

    def monotonic(self):
        return self.now

    def wait(self, duration):
        self.now += duration

    def is_set(self):
        return self.stopped


class ActivityTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.home = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.stack.enter_context(patch.object(Path, "home", return_value=self.home))
        self.stack.enter_context(patch.object(scans, "elevated", return_value=False))
        self.clock = _Clock()
        self.stack.enter_context(patch.object(checks, "time", self.clock))
        self.nvidia = self.stack.enter_context(patch.object(checks, "_nvidia_tool", return_value=None))
        self.command = self.stack.enter_context(patch.object(scans, "command",
                                              side_effect=AssertionError("Unexpected command")))
        self.read_connections = checks._connected
        self.connections = self.stack.enter_context(patch.object(checks, "_connected", return_value=[]))
        self.net = self.stack.enter_context(patch.object(checks.psutil, "net_io_counters",
            side_effect=lambda **_: SimpleNamespace(bytes_sent=int(self.clock.now * 4_000_000),
                                                   bytes_recv=int(self.clock.now * 8_000_000))))
        self.pid = 921457
        self.item = dict(pid=self.pid, name="renderer", username="operator", create_time=1.25,
                         exe=str(self.home / "Downloads/renderer"))
        self.process = Mock()
        self.process.name.side_effect = lambda: self.item["name"]
        self.process.username.return_value = "operator"
        self.process.create_time.return_value = 1.25
        self.process.exe.side_effect = lambda: self.item["exe"]
        self.process.is_running.return_value = True
        self.process.cpu_times.side_effect = lambda: SimpleNamespace(user=self.clock.now, system=0)
        self.process.cmdline.return_value = ["program", "PRIVATE"]
        self.get_process = self.stack.enter_context(patch.object(checks.psutil, "Process",
                                                    return_value=self.process))
        self.processes = Mock(return_value=([self.item], 0))
        self.stop = threading.Event()

    def _local_exe(self, name):
        path = self.home / "Downloads" / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"test data only")
        self.item.update(name=name, exe=str(path))

    def _sample(self, indicators=None):
        observation = checks.sample_activity(self.clock, self.processes, indicators=indicators)
        return SimpleNamespace(activity=lambda: observation)

    def _peers(self):
        self.connections.side_effect = [
            [(self.pid, f"11.0.0.{n}", 443) for n in range(1, 10)],
            [(self.pid, f"11.0.0.{n}", 443) for n in range(1, 40)]]

    def test_one_observation_and_no_alert_for_high_cpu_gpu_or_upload_alone(self):
        self.nvidia.return_value = self.home / "nvidia-smi"
        self.command.side_effect = [(0, "94\n92\n"), (0, f"{self.pid}\n")]
        self.connections.return_value = [(self.pid, "11.0.0.1", 443)]
        tools = self._sample()
        behavior, botnet, bandwidth = [runner(progress, self.stop, tools) for runner in
            (checks.scan_behavior, checks.scan_botnet, checks.scan_bandwidth)]
        self.assertEqual(behavior.report["gpu_state"], "sampled")
        self.assertEqual(behavior.report["gpu_percent"], 94)
        self.assertEqual(behavior.report["gpu_processes"], 1)
        self.assertEqual(behavior.report["busy_cpu"], 1)
        self.assertEqual(botnet.report["public_processes"], 1)
        self.assertTrue(bandwidth.report["steady_upload"])
        self.assertAlmostEqual(bandwidth.report["sent_bps"], 4_000_000, delta=3)
        for result in (behavior, botnet, bandwidth):
            self.assertEqual(result.findings, [])
            self.assertEqual(result.report["matches"], 0)
        self.processes.assert_called_once_with()
        self.assertEqual(self.net.call_count, 3)
        self.assertEqual(self.connections.call_count, 2)
        self.assertEqual(self.command.call_count, 2)
        self.assertAlmostEqual(self.clock.now, 10 + 2 * checks.INTERVAL)

    def test_mining_signals_have_no_command_line_or_peer_disclosure(self):
        self._local_exe("XMRig.EXE")
        self.connections.return_value = [(self.pid, "11.0.0.1", 443)]
        self.process.cmdline.return_value = ["program", "stratum+tcp://PRIVATE", "--coin=PRIVATE"]
        tools = self._sample()
        result = checks.scan_behavior(progress, self.stop, tools)
        self.assertEqual(result.state, "review")
        finding = result.findings[0]
        self.assertTrue(finding.tripwire and finding.actionable)
        self.assertEqual(finding.process, self.item)
        self.assertEqual(finding.file.path, Path(self.item["exe"]))
        for obj in (tools.activity(), result):
            text = json.dumps(asdict(obj), default=str)
            self.assertNotIn("11.0.0.1", text)
            self.assertNotIn("PRIVATE", text)

    def test_generic_interpreter_never_grants_file_or_process_action(self):
        self._local_exe("python.exe")
        self.process.cmdline.return_value = ["python", "stratum+ssl://PRIVATE", "--rig-id", "PRIVATE"]
        finding = checks.scan_behavior(progress, self.stop, self._sample()).findings[0]
        self.assertFalse(finding.actionable)
        self.assertIsNone(finding.process)
        self.assertIsNone(finding.file)

    def test_verified_feed_is_independent_and_read_only_even_on_an_eligible_binary(self):
        self._local_exe("renderer")
        self.connections.return_value = [(self.pid, "::ffff:11.0.0.1", 443),
                                         (self.pid, "11.0.0.1", 443),
                                         (self.pid, "127.0.0.1", 443)]
        tools = self._sample(frozenset({"11.0.0.1", "127.0.0.1"}))
        result = checks.scan_botnet(progress, self.stop, tools)
        self.assertEqual(result.report["feed_matches"], 1)
        self.assertEqual(result.report["public_connections"], 1)
        finding, = result.findings
        self.assertTrue(finding.tripwire)
        self.assertEqual(finding.pid, self.pid)
        self.assertFalse(finding.actionable)
        self.assertIsNone(finding.process)
        self.assertIsNone(finding.file)
        self.assertNotIn("11.0.0.1", repr(tools.activity()) + repr(result))
        self.assertNotIn("127.0.0.1", repr(result))

    def test_lost_process_identity_retains_feed_evidence_without_pid(self):
        self.connections.return_value = [(self.pid, "11.0.0.1", 443)]
        self.process.create_time.side_effect = [1.25, 9.5]
        tools = self._sample({"11.0.0.1"})
        result = checks.scan_botnet(progress, self.stop, tools)
        self.assertGreater(result.report["gaps"], 0)
        self.assertEqual(result.report["checked"], 0)
        self.assertIsNone(result.findings[0].pid)
        self.assertIsNone(result.findings[0].file)
        self.assertEqual(checks.scan_behavior(progress, self.stop, tools).state, "limited")

    def test_unattributed_public_contact_no_destination_retained(self):
        self.connections.return_value = [(None, "11.0.0.1", 443)]
        tools = self._sample({"11.0.0.1"})
        result = checks.scan_botnet(progress, self.stop, tools)
        self.assertEqual(result.report["feed_matches"], 1)
        self.assertIsNone(result.findings[0].pid)
        self.assertNotIn("11.0.0.1", repr(result))

    def test_broad_contact_is_review_only_for_unknown_client(self):
        self._peers()
        tools = self._sample()
        for runner in (checks.scan_botnet, checks.scan_bandwidth):
            result = runner(progress, self.stop, tools)
            self.assertEqual(result.state, "review")
            finding, = result.findings
            self.assertFalse(finding.tripwire or finding.actionable)
            self.assertIsNone(finding.file)
            self.assertIsNone(finding.process)

    def test_named_bot_with_broad_peer_pattern_needs_current_ownership(self):
        self._local_exe("mirai")
        self._peers()
        tools = self._sample()
        result = checks.scan_botnet(progress, self.stop, tools)
        self.assertEqual(result.report["broad_peers"], 1)
        self.assertTrue(result.findings[0].actionable)
        self.assertTrue(result.findings[0].tripwire)
        self.process.username.return_value = "other"
        finding = checks.scan_botnet(progress, self.stop, tools).findings[0]
        self.assertFalse(finding.actionable)
        self.assertIsNone(finding.process)
        self.assertIsNone(finding.file)

    def test_relay_contact_is_distinct_from_host_upload_rate(self):
        self._local_exe("honeygain.exe")
        self.connections.return_value = [(self.pid, "11.0.0.1", 443)]
        self.net.side_effect = PermissionError
        result = checks.scan_bandwidth(progress, self.stop, self._sample())
        self.assertEqual(result.report["proxy_processes"], 1)
        self.assertIsNone(result.report["sent_bps"])
        self.assertGreater(result.report["gaps"], 0)
        self.assertTrue(result.findings[0].actionable)
        self.assertIsNotNone(result.findings[0].file)
        self.assertIn("cannot establish", result.findings[0].detail)

    def test_failed_gpu_read_permissions_and_counter_reset_are_reported(self):
        self.nvidia.return_value = self.home / "nvidia-smi"
        self.command.side_effect = [(0, "N/A\n")]
        self.process.cpu_times.side_effect = checks.psutil.AccessDenied()
        self.connections.side_effect = PermissionError
        self.net.side_effect = [SimpleNamespace(bytes_sent=value, bytes_recv=value) for value in (5, 0, 20)]
        tools = self._sample()
        self.assertEqual(tools.activity().gpu_state, "partial")
        for runner in (checks.scan_botnet, checks.scan_bandwidth, checks.scan_behavior):
            self.assertEqual(runner(progress, self.stop, tools).state, "limited")
        self.assertIsNone(tools.activity().sent_bps)

    def test_caps_and_cancellation(self):
        self.connections.return_value = [(self.pid, "11.0.0.1", 443)] * 20
        with patch.object(checks, "MAX_CONNECTIONS", 1), patch.object(checks, "MAX_ARGUMENT_READS", 0):
            sample = self._sample().activity()
        self.assertGreater(sample.network_gaps, 0)
        self.assertGreater(sample.cpu_gaps, 0)
        self.process.cmdline.assert_not_called()
        self.clock.wait = lambda _: setattr(self.clock, "stopped", True)
        with self.assertRaises(scans.Cancelled):
            self._sample()

    def test_non_nvidia_and_standalone_tools(self):
        with patch.object(scans, "process_data", return_value=([self.item], 0)):
            result = checks.scan_behavior(progress, self.clock, object())
        self.assertEqual(result.report["gpu_state"], "unavailable")
        self.assertEqual(result.report["gaps"], 0)
        self.command.assert_not_called()

    def test_mining_review_never_reads_another_users_arguments(self):
        self.item["username"] = "other"
        result = checks.scan_behavior(progress, self.stop, self._sample())
        self.process.cmdline.assert_not_called()
        self.assertEqual(result.state, "limited")

    def test_program_change_cannot_inherit_feed_receipt(self):
        self.connections.return_value = [(self.pid, "11.0.0.1", 443)]
        self.process.exe.side_effect = lambda: str(self.home / "other")
        result = checks.scan_botnet(progress, self.stop, self._sample({"11.0.0.1"}))
        self.assertGreater(result.report["gaps"], 0)
        self.assertIsNone(result.findings[0].pid)

    def test_batch_inventory_reuses_one_indicator_and_activity_read(self):
        from concurrent.futures import ThreadPoolExecutor
        from mini_scanner import intelligence
        self.connections.return_value = [(self.pid, "11.0.0.1", 443)]
        indicators = intelligence.Indicators(frozenset({"11.0.0.1"}), {})
        with patch.object(intelligence, "load", return_value=indicators) as feeds, \
                patch.object(scans, "process_data", return_value=([self.item], 0)) as read, \
                ThreadPoolExecutor(max_workers=3) as workers:
            inventory = scans._ScanInventory(self.clock, self.home / "tools")
            futures = [workers.submit(scans.RUNNERS[key], progress, self.clock, inventory)
                       for key in ("behavior", "botnet", "bandwidth")]
            results = [task.result() for task in futures]
        self.assertEqual([result.report["kind"] for result in results], ["behavior", "botnet", "bandwidth"])
        self.assertEqual(results[1].report["feed_matches"], 1)
        self.assertEqual(self.net.call_count, 3)
        self.assertEqual(self.connections.call_count, 2)
        feeds.assert_called_once()
        read.assert_called_once()

    def test_argument_examples_are_not_mining_protocol_configuration(self):
        self.process.cmdline.return_value = ["editor", "Documentation for stratum://PRIVATE", "--coin"]
        self.assertEqual(checks.scan_behavior(progress, self.stop, self._sample()).findings, [])

    def test_tcp_readers_ignore_listeners_and_do_not_request_hostnames(self):
        peer = SimpleNamespace(ip="11.0.0.1", port=443)
        established = SimpleNamespace(status="ESTABLISHED", pid=self.pid, raddr=peer)
        listen = SimpleNamespace(status="LISTEN", pid=self.pid, raddr=peer)
        with patch.object(checks, "sys", SimpleNamespace(platform="win32")), \
                patch.object(checks.psutil, "net_connections", return_value=[listen, established]):
            self.assertEqual(list(self.read_connections(self.stop)), [(self.pid, peer.ip, peer.port)])
        self.command.side_effect = [(0, f"p{self.pid}\nn10.1.1.1:8123->11.0.0.1:443\n")]
        with patch.object(checks, "sys", SimpleNamespace(platform="darwin")):
            self.assertEqual(list(self.read_connections(self.stop)), [(self.pid, peer.ip, peer.port)])
        argv = self.command.call_args.args[0]
        self.assertEqual(argv[0], "/usr/sbin/lsof")
        self.assertIn("-nP", argv)
        self.assertIn("-sTCP:ESTABLISHED", argv)

    def test_high_confidence_report_survives_display_limit(self):
        sample = checks._Sample(rows=[checks._Observation(dict(self.item, pid=i), broad=True)
                                      for i in range(1, 105)], feed_pids={123})
        result = checks.scan_botnet(progress, self.stop, SimpleNamespace(activity=lambda: sample))
        self.assertEqual(result.report["matches"], 105)
        self.assertEqual(result.report["omitted"], 5)
        self.assertEqual(len(result.findings), 100)
        self.assertTrue(result.findings[0].tripwire)
        self.assertFalse(result.findings[0].actionable)

    def test_truncated_table_cannot_make_existing_connections_appear_new(self):
        # Both tables contain identical contacts in a different order. The
        # first 32 entries hide some peers in only one of the two snapshots.
        mine = [(self.pid, f"11.0.0.{n}", 443) for n in range(1, 33)]
        others = [(self.pid + 1, f"11.0.1.{n}", 80) for n in range(1, 25)]
        self.connections.side_effect = [mine[:8] + others + mine[8:], mine + others]
        with patch.object(checks, "MAX_CONNECTIONS", 32):
            tools = self._sample({"11.0.0.31"})
        result = checks.scan_botnet(progress, self.stop, tools)
        self.assertEqual(result.report["broad_peers"], 0)
        self.assertEqual(result.report["feed_matches"], 1)
        self.assertEqual(result.report["matches"], 1)
        self.assertGreater(result.report["gaps"], 0)
        self.assertFalse(checks.scan_bandwidth(progress, self.stop, tools).findings)

    def test_review_only_feed_matches_do_not_spend_file_identity_budget(self):
        self._local_exe("mirai")
        rows = [checks._Observation(dict(self.item), broad=True, public=45) for _ in range(8)]
        sample = checks._Sample(rows=rows, feed_pids={1, 2, 3, 4, 5})
        with patch.object(checks, "_identity", wraps=checks._identity) as read:
            result = checks.scan_botnet(progress, self.stop, SimpleNamespace(activity=lambda: sample))
        self.assertEqual(read.call_count, checks.MAX_IDENTITIES)
        self.assertEqual(sum(item.actionable for item in result.findings), checks.MAX_IDENTITIES)
        self.assertTrue(all(item.process is None for item in result.findings if item.pid != self.pid))

    def test_command_budget_prioritizes_recognized_miner_even_during_idle_interval(self):
        self._local_exe("xmrig.exe")
        self.process.cpu_times.side_effect = lambda: SimpleNamespace(user=0.2, system=0)
        self.process.cmdline.return_value = ["program", "--url=stratum+tcp://PRIVATE"]
        other = dict(self.item, pid=self.pid + 1, exe=None, name="browser")
        self.processes.return_value = ([other, self.item], 0)
        self.connections.return_value = [(other["pid"], "11.0.0.1", 443)]
        with patch.object(checks, "MAX_ARGUMENT_READS", 1):
            result = checks.scan_behavior(progress, self.stop, self._sample())
        self.assertEqual(result.report["busy_cpu"], 0)
        self.assertEqual(result.report["gaps"], 1)
        self.assertEqual(result.findings[0].pid, self.pid)
        self.assertIn("NVIDIA telemetry unavailable", result.message)
        self.assertNotIn("PRIVATE", str(result))
        self.process.cmdline.assert_called_once()

    def test_gpu_context_outside_the_process_inventory_is_partial(self):
        self.nvidia.return_value = self.home / "nvidia-smi"
        self.command.side_effect = [(0, "96\n"), (0, "19252\n")]
        result = checks.scan_behavior(progress, self.stop, self._sample())
        self.assertEqual(result.report["gpu_state"], "partial")
        self.assertEqual(result.report["gpu_processes"], 0)
        self.assertEqual(result.state, "limited")
        self.assertFalse(result.findings)

    def test_missing_owners_cannot_turn_into_false_fan_out(self):
        current = [(self.pid, f"11.0.0.{n}", 443) for n in range(1, 33)]
        earlier = current[:8] + [(None, ip, port) for _, ip, port in current[8:]]
        self.connections.side_effect = [earlier, current]
        result = checks.scan_botnet(progress, self.stop, self._sample())
        self.assertFalse(result.findings)
        self.assertEqual(result.state, "limited")
