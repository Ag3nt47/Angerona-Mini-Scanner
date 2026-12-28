"""Bounded public indicator updates. Fetch lists, never contact listed addresses."""
from __future__ import annotations

from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from ipaddress import ip_address
from http.client import HTTPException
import json
import math
import time
from urllib import request

from .storage import read_json, write_json

SOURCES = {
    "feodo": ("Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist.json"),
    "et": ("Emerging Threats", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"),
}
MAX_BYTES = 1024 * 1024
MAX_ADDRESSES = 20000
MAX_AGE = 7 * 86400
REFRESH_AGE = 24 * 3600


class Outdated(ValueError):
    """A list whose publication date is outside our accepted window."""


class _FixedOrigin(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("Feed redirects are disabled.")


def _validate(rows):
    if type(rows) is not list or not 0 < len(rows) <= MAX_ADDRESSES:
        raise ValueError("Unexpected indicator count.")
    addresses = set()
    for text in rows:
        if type(text) is not str or len(text) > 45 or "%" in text:
            raise ValueError("Unexpected address format.")
        ip = ip_address(text)
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            raise ValueError("Only public unicast addresses are accepted.")
        addresses.add(str(ip))
    return frozenset(addresses)


def parse(key, data):
    if not data or len(data) > MAX_BYTES:
        raise ValueError("Indicator size limit.")
    text = data.decode("utf-8-sig")
    if key == "feodo":
        records = json.loads(text)
        if (type(records) is not list or len(records) > MAX_ADDRESSES
                or any(type(row) is not dict or not isinstance(row.get("malware"), str)
                       or row.get("status") not in {"online", "offline"} for row in records)):
            raise ValueError("Unexpected Feodo Tracker response.")
        return _validate([row.get("ip_address") for row in records])
    if key == "et":
        return _validate([line.strip() for line in text.splitlines()
                          if line.strip() and not line.lstrip().startswith("#")])
    raise ValueError("Unknown indicator source.")


def _time_ok(timestamp, now, limit):
    return (type(timestamp) in (int, float) and 0 < timestamp < 2**53
            and math.isfinite(timestamp) and -300 <= now - timestamp <= limit)


def _download(key, stop):
    url = SOURCES[key][1]
    req = request.Request(url, headers={"User-Agent": "Angerona-Mini-Scanner/1 (indicator updates)",
                                        "Accept-Encoding": "identity"})
    deadline = time.monotonic() + 12
    with request.build_opener(_FixedOrigin()).open(req, timeout=5) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("Feed request was not accepted.")
        published = parsedate_to_datetime(response.headers.get("Last-Modified", "")).timestamp()
        if not _time_ok(published, time.time(), MAX_AGE):
            raise Outdated("Outdated indicators.")
        data = bytearray()
        while len(data) <= MAX_BYTES:
            if stop.is_set() or time.monotonic() >= deadline:
                raise TimeoutError
            part = response.read1(65536)
            if not part:
                break
            data.extend(part)
        size = response.headers.get("Content-Length")
        if size is not None and int(size) != len(data):
            raise ValueError("Incomplete download.")
        return published, parse(key, data)


@dataclass(frozen=True)
class Indicators:
    addresses: frozenset
    sources: dict


def _cache(root, key):
    return root / f"indicators-{key}.json"


def load(root):
    """Expired or malformed lists cannot produce a match or clear prior evidence."""
    now = time.time()
    addresses, sources = set(), {}
    for key in SOURCES:
        try:
            entry = read_json(_cache(root, key), 2 * MAX_BYTES)
            if type(entry["schema"]) is not int or entry["schema"] != 1 or entry["source"] != key:
                raise ValueError
            if (not _time_ok(entry["published"], now, MAX_AGE)
                    or not _time_ok(entry["checked"], now, REFRESH_AGE)
                    or entry["published"] > entry["checked"] + 300):
                sources[key] = "expired"
                continue
            values = _validate(entry["addresses"])
            addresses.update(values)
            sources[key] = len(values)
        except (OSError, ValueError, TypeError, KeyError, RecursionError):
            sources[key] = "unavailable"
    return Indicators(frozenset(addresses), sources)


def refresh(root, stop, notify=None):
    """Replace each cache atomically only after complete validation."""
    updated = []
    for key in SOURCES:
        def status(stage, count=0):
            if notify is not None:
                notify(key, stage, count)

        if stop.is_set():
            break
        status("retrieving")
        try:
            published, addresses = _download(key, stop)
            if stop.is_set():
                break
            status("validating", len(addresses))
            now = time.time()
            if not _time_ok(published, now, MAX_AGE):
                raise Outdated("Outdated indicators.")
            addresses = sorted(_validate(list(addresses)))
            try:
                old = read_json(_cache(root, key), 2 * MAX_BYTES)
                if (type(old) is not dict or old.get("source") != key
                        or type(old.get("schema")) is not int or old["schema"] != 1
                        or not _time_ok(old.get("published"), now, MAX_AGE)
                        or not _time_ok(old.get("checked"), now, MAX_AGE)
                        or old["published"] > old["checked"] + 300):
                    old = {}
                else:
                    _validate(old.get("addresses"))
            except (OSError, ValueError, RecursionError):
                old = {}
            if old.get("published", 0) > published:
                raise ValueError("An earlier list cannot replace a recent one.")
            changed = old.get("addresses") != addresses
            if changed:
                if old:
                    status("updating", len(set(addresses).difference(old["addresses"])))
                status("installing", len(addresses))
            if stop.is_set():
                break
            write_json(_cache(root, key), {"schema": 1, "source": key, "published": published,
                                          "checked": now, "addresses": addresses})
            status("installed" if changed else "unchanged", len(addresses))
            updated.append(key)
        except (OSError, ValueError, HTTPException, TypeError, OverflowError, RecursionError) as exc:
            if not stop.is_set():
                status("expired" if isinstance(exc, Outdated) else "failed")
    return updated
