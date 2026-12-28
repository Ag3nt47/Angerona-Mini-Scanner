"""Offline public-feed contract checks. All addresses are inert parser fixtures."""
from email.utils import formatdate
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from mini_scanner import intelligence as feeds
from mini_scanner.storage import read_json, write_json


NOW = 1_800_000_000
# Reserved example networks are intentionally rejected by the public-unicast
# parser. These example public DNS addresses are never contacted or shipped.
FIRST = "1.1.1.1"
SECOND = "8.8.8.8"
ET = f"# Synthetic test\n{SECOND}\n{SECOND}\n".encode()
FEODO = json.dumps([{"ip_address": FIRST, "malware": "fixture", "status": "online"}]).encode()


class Response(io.BytesIO):
    def __init__(self, key, body, *, published=NOW, size=None, status=200):
        super().__init__(body)
        self.url = feeds.SOURCES[key][1]
        self.status = status
        self.headers = {"Last-Modified": formatdate(published, usegmt=True),
                        "Content-Length": str(len(body) if size is None else size)}

    def geturl(self):
        return self.url


class Indicators(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.stop = threading.Event()
        self.opener = Mock()
        self.opener.open.side_effect = AssertionError("Unexpected feed request")
        for plug in (patch.object(feeds.request, "build_opener", return_value=self.opener),
                     patch.object(feeds.time, "time", return_value=NOW),
                     patch("socket.socket.connect", side_effect=AssertionError("No network allowed"))):
            plug.start()
            self.addCleanup(plug.stop)

    def cache(self, key, **fields):
        data = dict(schema=1, source=key, published=NOW - 7200, checked=NOW - 45, addresses=[SECOND])
        data.update(fields)
        path = self.root / f"indicators-{key}.json"
        write_json(path, data)
        return path

    def test_supported_formats_and_unique_public_addresses(self):
        self.assertEqual(feeds.parse("et", ET), {SECOND})
        self.assertEqual(feeds.parse("feodo", FEODO), {FIRST})
        self.assertEqual(feeds.parse("et", b"2606:4700:4700:0:0:0:0:1111"), {"2606:4700:4700::1111"})
        self.assertEqual(feeds.parse("feodo", FEODO.replace(b"online", b"offline")), {FIRST})

    def test_rejects_private_nonunicast_malformed_and_mixed_lists(self):
        for value in ("127.0.0.1", "192.168.1.1", "10.1.0.1", "224.0.0.1", "::1", "fe80::1%en0",
                      "invalid", "127.0.0.0/8", "0.0.0.0", "file.invalid"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                feeds.parse("et", ET + value.encode())
        for data in (b"{}", b"[]", b"wrong", b"[{}]", b"[true]", FEODO.replace(b"online", b"other"),
                     FEODO.replace(FIRST.encode(), b"127.0.0.1"), b"x" * (feeds.MAX_BYTES + 1)):
            with self.assertRaises(ValueError):
                feeds.parse("feodo", data)
        with self.assertRaises(ValueError):
            feeds.parse("unknown", ET)
        with patch.object(feeds, "MAX_ADDRESSES", 1), self.assertRaises(ValueError):
            feeds.parse("et", ET)

    def test_refresh_only_uses_declared_sources_and_rolls_cache_forward(self):
        previous = self.cache("feodo", checked=NOW - feeds.REFRESH_AGE - 1)
        self.opener.open.side_effect = [Response("feodo", FEODO), Response("et", ET)]
        self.assertEqual(feeds.refresh(self.root, self.stop), ["feodo", "et"])
        self.assertEqual([call.args[0].full_url for call in self.opener.open.call_args_list],
                         [url for _, url in feeds.SOURCES.values()])
        self.assertEqual(read_json(previous)["addresses"], [FIRST])
        snapshot = feeds.load(self.root)
        self.assertEqual(snapshot.addresses, {FIRST, SECOND})
        self.assertEqual(snapshot.sources, {"feodo": 1, "et": 1})
        self.assertFalse(any(self.root.glob(".write-*")))

    def test_expired_missing_and_invalid_cache_entries_are_excluded(self):
        self.assertEqual(feeds.load(self.root).addresses, set())
        self.cache("feodo", addresses=[FIRST])
        for fields, expected in [
            ({"published": NOW - feeds.MAX_AGE - 1}, "expired"),
            ({"checked": NOW - feeds.REFRESH_AGE - 1}, "expired"),
            ({"published": NOW + 301}, "expired"),
            ({"checked": True}, "expired"),
            ({"source": "feodo"}, "unavailable"),
            ({"addresses": [SECOND, "::1"]}, "unavailable"),
            ({"schema": 2}, "unavailable"),
            ({"schema": True}, "unavailable"),
        ]:
            with self.subTest(fields=fields):
                self.cache("et", **fields)
                snapshot = feeds.load(self.root)
                self.assertEqual(snapshot.sources, {"feodo": 1, "et": expected})
                self.assertEqual(snapshot.addresses, {FIRST})
        self.opener.open.assert_not_called()

    def test_bad_downloads_leave_previous_valid_copy_intact(self):
        previous = self.cache("feodo")
        original = previous.read_bytes()
        missing_date = Response("feodo", FEODO)
        missing_date.headers.clear()
        for bad in (Response("feodo", FEODO, status=206),
                    Response("et", FEODO), Response("feodo", FEODO, size=len(FEODO) + 1),
                    Response("feodo", b"<html>service unavailable</html>"), missing_date,
                    Response("feodo", FEODO, published=NOW - feeds.MAX_AGE - 1),
                    Response("feodo", FEODO, published=NOW + 301),
                    Response("feodo", b"x" * (feeds.MAX_BYTES + 1)), OSError("offline")):
            self.opener.open.side_effect = [bad, OSError("offline")]
            self.assertEqual(feeds.refresh(self.root, self.stop), [])
            self.assertEqual(previous.read_bytes(), original)
        self.assertEqual(feeds.load(self.root).addresses, {SECOND})

    def test_one_source_can_update_while_another_is_unavailable(self):
        self.opener.open.side_effect = [TimeoutError(), Response("et", ET)]
        self.assertEqual(feeds.refresh(self.root, self.stop), ["et"])
        self.assertEqual(feeds.load(self.root).sources, {"feodo": "unavailable", "et": 1})

    def test_cancellation_before_during_and_after_download_preserves_prior_evidence(self):
        previous = self.cache("feodo")
        original = previous.read_bytes()
        self.stop.set()
        self.assertEqual(feeds.refresh(self.root, self.stop), [])
        self.opener.open.assert_not_called()
        for when in ("data", "eof"):
            self.stop.clear()
            response = Response("feodo", FEODO)
            read = response.read1

            def cancel(size):
                chunk = read(size)
                if bool(chunk) == (when == "data"):
                    self.stop.set()
                return chunk

            response.read1 = cancel
            self.opener.open.side_effect = [response]
            self.assertEqual(feeds.refresh(self.root, self.stop), [])
            self.assertEqual(previous.read_bytes(), original)

    def test_older_publication_cannot_replace_an_accepted_list(self):
        previous = self.cache("feodo", published=NOW - 3600)
        original = previous.read_bytes()
        self.opener.open.side_effect = [Response("feodo", FEODO, published=NOW - 7200), OSError("offline")]
        progress = []
        updated = feeds.refresh(self.root, self.stop, lambda *event: progress.append(event))
        self.assertEqual(updated, [])
        self.assertEqual(previous.read_bytes(), original)
        self.assertIn(("feodo", "failed", 0), progress)
        self.assertIn(("et", "failed", 0), progress)
        self.assertNotIn(FIRST, repr(progress))

    def test_progress_distinguishes_install_from_confirmed_unchanged_list(self):
        cache = self.cache("et", published=NOW - feeds.REFRESH_AGE - 3600, checked=NOW - feeds.REFRESH_AGE - 1)
        self.opener.open.side_effect = [Response("feodo", FEODO), Response("et", ET)]
        events = []
        updated = feeds.refresh(self.root, self.stop, lambda *event: events.append(event))
        self.assertEqual(updated, ["feodo", "et"])
        self.assertEqual(events, [
            ("feodo", "retrieving", 0), ("feodo", "validating", 1),
            ("feodo", "installing", 1), ("feodo", "installed", 1),
            ("et", "retrieving", 0), ("et", "validating", 1), ("et", "unchanged", 1),
        ])
        self.assertEqual(read_json(cache)["checked"], NOW)
        self.assertEqual(feeds.load(self.root).sources, {"feodo": 1, "et": 1})

    def test_cancel_before_install_preserves_previous_cache(self):
        cache = self.cache("feodo")
        original = cache.read_bytes()
        self.opener.open.side_effect = [Response("feodo", FEODO)]

        def stop_at_install(key, stage, count):
            if stage == "installing":
                self.stop.set()

        self.assertEqual(feeds.refresh(self.root, self.stop, stop_at_install), [])
        self.assertEqual(cache.read_bytes(), original)

    def test_redirects_are_rejected(self):
        with self.assertRaises(ValueError):
            feeds._FixedOrigin().redirect_request(None, None, 301, None, None, "https://example.invalid/")


if __name__ == "__main__":
    unittest.main()
