"""What each scanner reveals: the content of its own report menu.

Every scanner answers a different question, so each one gets its own menu
built from the facts that scanner recorded (``Result.report``) instead of a
shared list of findings. This module has no Qt imports; ``scanner_view`` draws
the menus it returns.
"""
from __future__ import annotations

from dataclasses import dataclass

GOOD, WARN, BAD, NEUTRAL = "good", "warn", "bad", "neutral"
STATE_TONES = {"clear": GOOD, "review": BAD, "limited": WARN, "error": BAD, "cancelled": WARN}
# Only these help pages can be opened from a report menu.
HELP_LINKS = (
    ("Access Now Helpline", "https://www.accessnow.org/help/"),
    ("Amnesty Security Lab", "https://securitylab.amnesty.org/get-help/"),
)
# Commercial ("mercenary") spyware in the indicator set that has been delivered
# through zero-click or one-click exploit chains, by the name Zero Breach uses.
MERCENARY_FAMILIES = (
    "Pegasus", "Predator", "Graphite", "KingSpawn", "Triangulation", "Candiru", "DevilsTongue",
    "Hermit", "RCSLab", "Heliconia", "Dante", "Reign",
)
# Zero Breach words these two steps for its own command line; say the same
# thing in terms of this app.
ZERO_STEPS = {
    "close-gaps": "Some checks could not run. Fix what is listed under “Could not be checked” where you can, "
                  "then run the scan again.",
    "update-indicators": "Update Zero Breach in Tools & updates so it compares this device with current "
                         "indicators, then scan again.",
}
ZERO_MODULES = {
    "browser": "Browser history, downloads and caches",
    "hash": "File fingerprints",
    "host": "Hosts file and host indicators",
    "exploited-software": "Software with exploited vulnerabilities",
    "wifi-settings": "Saved Wi-Fi settings",
    "trust-settings": "Certificates, proxy and DNS settings",
    "doors": "Remote-access software and exposed settings",
    "unix-host": "Startup files, shell history and logs",
    "windows": "Windows host records",
    "patterns": "Known spyware file patterns",
}


@dataclass(frozen=True)
class Row:
    label: str
    value: str = ""
    tone: str = NEUTRAL
    # A short status or count is drawn in its tone's colour; list entries are not.
    strong: bool = True


@dataclass(frozen=True)
class Section:
    title: str
    rows: tuple[Row, ...]
    note: str = ""


@dataclass(frozen=True)
class Menu:
    key: str
    name: str
    question: str
    headline: str
    tone: str
    summary: str
    reveals: tuple[str, ...]
    sections: tuple[Section, ...] = ()
    links: tuple[tuple[str, str], ...] = ()
    findings: int = 0

    def text(self):
        """The whole menu as plain text, for copying."""
        lines = [self.name, self.question, "", self.headline, self.summary, "", "What this scanner reveals"]
        lines += ["  - " + item for item in self.reveals]
        for section in self.sections:
            lines += ["", section.title]
            if section.note:
                lines.append("  " + section.note)
            lines += ["  - " + row.label + (" · " + row.value if row.value else "") for row in section.rows]
        return "\n".join(lines)


def plural(count, singular, plural_form=None):
    return f"{count:,} {singular if count == 1 else plural_form or singular + 's'}"


def number(facts, key):
    value = facts.get(key)
    return value if type(value) is int and value >= 0 else None


def rows_of(facts, key):
    value = facts.get(key)
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def text_of(value, limit=420):
    return str(value)[:limit] if isinstance(value, (str, int)) and not isinstance(value, bool) else ""


def finding_rows(result, limit=12, tone=BAD):
    rows = [Row(text_of(item.title, 200), text_of(item.path or item.detail, 300), tone if item.actionable else NEUTRAL,
                strong=False) for item in result.findings[:limit]]
    if len(result.findings) > limit:
        rows.append(Row(f"… and {len(result.findings) - limit:,} more in Review findings"))
    return tuple(rows)


# -- Zero Breach -------------------------------------------------------------

def zero_menu(result, facts):
    matches = number(facts, "matches") or 0
    references = number(facts, "references") or 0
    withdrawn = number(facts, "withdrawn") or 0
    gaps = [text_of(gap, 320) for gap in facts.get("gaps", []) if text_of(gap, 320)] if isinstance(facts.get("gaps"), list) else []
    if matches:
        headline, tone = "Possible spyware evidence found", BAD
        summary = (f"{plural(matches, 'known spyware indicator')} matched on this device. A match is evidence to "
                   "review with the details below; it is not proof that this device is infected.")
    elif result.state == "clear":
        headline, tone = "No known spyware indicators found in the places checked", GOOD
        summary = ("Zero Breach found no trace of the spyware it knows about. It checks publicly documented "
                   "spyware only, so this is not a clean bill of health.")
    else:
        headline, tone = "No known spyware indicators found, but some places could not be checked", WARN
        summary = "Nothing was cleared in the places listed under “Could not be checked”."
    if doctrine := text_of(facts.get("doctrine")):
        summary += " Zero Breach: “" + doctrine + "”"

    sections = [Section("Signs of spying", (
        Row("Known spyware indicators matched", f"{matches:,}", BAD if matches else GOOD),
        Row("References only (saved links or advertising traces)", f"{references:,}", WARN if references else NEUTRAL),
        Row("Matches on withdrawn indicators", f"{withdrawn:,}", WARN if withdrawn else NEUTRAL),
        Row("Events placed on the evidence timeline", f"{number(facts, 'timeline') or 0:,}"),
        Row("Pieces of evidence that corroborate each other", f"{number(facts, 'correlations') or 0:,}",
            BAD if number(facts, "correlations") else NEUTRAL),
    ), "A reference or an advertising trace alone is not a reason to assume infection.")]
    if matches and result.findings:
        sections.append(Section("Matches to review", finding_rows(result)))

    families = facts.get("families") if isinstance(facts.get("families"), dict) else {}
    if families or number(facts, "indicators") is not None:
        names = sorted(str(name) for name in families)
        mercenary = [name for name in names if any(marker.casefold() in name.casefold() for marker in MERCENARY_FAMILIES)]
        age = number(facts, "indicator_age_days")
        rows = [Row("Published indicators compared with this device", f"{number(facts, 'indicators') or 0:,}")]
        if mercenary:
            rows.append(Row("Mercenary spyware used in zero-click and one-click attacks", ", ".join(mercenary)[:600]))
        if names:
            rows.append(Row(f"All {plural(len(names), 'spyware family', 'spyware families')} checked", ", ".join(names)[:1400]))
        if age is not None:
            stale = facts.get("indicators_stale") is True
            rows.append(Row("Age of the indicator data", plural(age, "day") + (" · out of date; update Zero Breach" if stale else ""),
                            WARN if stale else NEUTRAL))
        sections.append(Section("Spyware it looked for", tuple(rows),
                                "Spyware that has never been publicly documented cannot be detected."))

    looked = []
    for module in rows_of(facts, "modules"):
        key = text_of(module.get("key"), 40)
        ran, missed, hits = (number(module, name) or 0 for name in ("ran", "not_run", "hits"))
        status = text_of(module.get("status"), 24).upper()
        if hits:
            value, row_tone = plural(hits, "match", "matches") + " to review", BAD
        elif status == "CLEAN" and not missed:
            value, row_tone = "Nothing found · " + plural(ran, "check") + " ran", GOOD
        elif ran:
            value, row_tone = f"Nothing found · {ran:,} of {ran + missed:,} checks ran", WARN if missed else GOOD
        else:
            value, row_tone = "Not checked", WARN
        if note := text_of(module.get("note"), 260):
            value += " · " + note
        looked.append(Row(ZERO_MODULES.get(key, key.replace("-", " ").capitalize()), value, row_tone))
    if looked:
        sections.append(Section("Where it looked", tuple(looked)))

    doors = rows_of(facts, "doors")
    open_doors = [door for door in doors if door.get("state") in {"open", "unknown"}]
    if doors:
        rows = [Row(text_of(door.get("title"), 220),
                    " ".join(filter(None, (text_of(door.get("why"), 300), text_of(door.get("fix"), 420)))),
                    BAD if door.get("state") == "open" and door.get("severity") == "high"
                    else WARN) for door in open_doors[:14]]
        closed = sum(door.get("state") == "closed" for door in doors)
        if closed:
            rows.append(Row(plural(closed, "door") + " already closed", "", GOOD))
        sections.append(Section("Doors left open", tuple(rows),
                                "Settings and programs that make spying on this device easier. Nothing was changed."))

    if leads := rows_of(facts, "leads"):
        sections.append(Section("Worth a look", tuple(
            Row(text_of(lead.get("what"), 260),
                " ".join(filter(None, (text_of(lead.get("usual_reason"), 360), text_of(lead.get("location"), 260)))), WARN)
            for lead in leads[:10]), "Not spyware matches: unusual items that are normally harmless."))

    if gaps:
        sections.append(Section("Could not be checked", tuple(Row(gap, "", WARN) for gap in gaps[:14]),
                                "Nothing was cleared in these places."))

    advice = [Row(text_of(item).replace("(listed under not_checked)", "(listed under “Could not be checked”)"))
              for item in facts.get("must_relay", []) if text_of(item)][:6] \
        if isinstance(facts.get("must_relay"), list) else []
    advice += [Row(ZERO_STEPS.get(step.get("id"), text_of(step.get("text"))))
               for step in rows_of(facts, "next_steps") if text_of(step.get("text"))][:5]
    if advice:
        sections.append(Section("What this result means and what to do next", tuple(advice)))
    return headline, tone, summary, tuple(sections)


# -- Other built-in scanners -------------------------------------------------

def miner_menu(result, facts):
    matches = len(result.findings)
    processes, unreadable = number(facts, "processes"), number(facts, "unreadable") or 0
    if matches:
        headline, tone = "A cryptominer may be running on this device", BAD
        summary = (f"{plural(matches, 'running program')} matched a known miner name. Review each one; "
                   "Kill process and Block miner are in Review findings.")
    elif result.state == "clear":
        headline, tone, summary = "No known cryptominer is running", GOOD, "No running program matched a known miner name."
    else:
        headline, tone = "No known cryptominer seen, with limited visibility", WARN
        summary = "Some running programs could not be read with this account’s permissions."
    rows = [Row("Programs matching a known miner", f"{matches:,}", BAD if matches else GOOD)]
    if processes is not None:
        rows.append(Row("Running programs inspected", f"{processes:,}"))
        rows.append(Row("Programs that could not be read", f"{unreadable:,}", WARN if unreadable else NEUTRAL))
    if signatures := number(facts, "signatures"):
        rows.append(Row("Miner names it knows", f"{signatures:,}"))
    sections = [Section("Mining activity", tuple(rows),
                        "A renamed miner is not recognized: this scanner matches program names and paths.")]
    if matches:
        sections.append(Section("Programs to review", tuple(
            Row(text_of(item.title, 200), " · ".join(filter(None, (f"PID {item.pid}" if item.pid else "", text_of(item.path, 300)))),
                BAD, strong=False) for item in result.findings[:12])))
    return headline, tone, summary, tuple(sections)


def defender_menu(result, facts):
    detections, code = number(facts, "detections"), facts.get("scan_exit")
    if result.state == "review":
        headline, tone = "Microsoft Defender reported a threat", BAD
        summary = "Open Windows Security → Protection history to see the threat and what Defender did with it."
    elif result.state == "clear":
        headline, tone = "Microsoft Defender found no threats", GOOD
        summary = "The quick scan finished and Defender recorded no detections in the last hour."
    else:
        headline, tone, summary = "The Defender scan needs a closer look", WARN, text_of(result.message)
    rows = [Row("Quick scan", "Finished" if code == 0 else "Threat reported" if code == 2 else
                f"Ended with code {code}" if type(code) is int else "No result", GOOD if code == 0 else BAD if code == 2 else WARN),
            Row("Detections in the last hour", "Could not be read" if detections is None else f"{detections:,}",
                WARN if detections is None else BAD if detections else GOOD)]
    sections = [Section("Windows Security", tuple(rows),
                        "A quick scan covers the places malware usually starts from, not every file.")]
    if result.findings:
        sections.append(Section("Detections", finding_rows(result)))
    return headline, tone, summary, tuple(sections)


def posture_menu(result, facts):
    controls = rows_of(facts, "controls")
    off = [control for control in controls if control.get("state") == "off"]
    unverified = [control for control in controls if control.get("state") == "unverified"]
    if off:
        headline, tone = "A built-in protection is turned off", BAD
        summary = "Turn on: " + ", ".join(text_of(control.get("name"), 60) for control in off) + "."
    elif result.state == "clear":
        headline, tone, summary = "Built-in protections are on", GOOD, "Every protection this scanner checks reported as enabled."
    else:
        headline, tone = "Some protections could not be confirmed", WARN
        summary = text_of(result.message)
    labels = {"on": ("On", GOOD), "off": ("Off or not reported as enabled", BAD), "unverified": ("Could not be verified", WARN)}
    rows = tuple(Row(text_of(control.get("name"), 80), *labels.get(control.get("state"), ("Unknown", WARN))) for control in controls)
    sections = [Section("Protections on this device", rows or finding_rows(result),
                        "Firewall, disk encryption and app checks limit what an attacker or a thief can reach.")]
    if unverified and not off:
        sections.append(Section("Why some are unconfirmed", (
            Row("The operating system did not report these with this account’s permissions", "", WARN),)))
    return headline, tone, summary, tuple(sections)


def startup_menu(result, facts):
    flagged, entries = len(result.findings), number(facts, "entries")
    if flagged:
        headline, tone = "Some programs that start automatically need review", BAD
        summary = (f"{plural(flagged, 'startup entry', 'startup entries')} "
                   "looked like a script or a broken link. Malware uses startup entries to survive a restart.")
    elif result.state == "clear":
        headline, tone, summary = "Nothing unusual starts with this device", GOOD, "No script-based or broken startup entry was found."
    else:
        headline, tone, summary = "Startup entries were only partly checked", WARN, text_of(result.message)
    states = {"checked": "", "missing": "Not present", "unreadable": "Could not be read"}
    rows = []
    for location in rows_of(facts, "locations"):
        state, count, marked = location.get("state"), number(location, "entries") or 0, number(location, "flagged") or 0
        value = states.get(state) or plural(count, "entry", "entries") + (f" · {marked:,} to review" if marked else " · nothing flagged")
        if state == "truncated":
            value = f"Only the first {count:,} entries were read"
        rows.append(Row(text_of(location.get("path"), 260), value,
                        BAD if marked else WARN if state in {"unreadable", "truncated"} else NEUTRAL if state == "missing" else GOOD))
    sections = [Section("Places that start programs automatically", tuple(rows) or (
        Row("Startup entries inspected", f"{entries:,}" if entries is not None else "Unknown"),))]
    if flagged:
        sections.append(Section("Entries to review", finding_rows(result)))
    return headline, tone, summary, tuple(sections)


def network_menu(result, facts):
    exposed, total = rows_of(facts, "exposed"), number(facts, "listeners")
    count = len(result.findings)
    if count:
        headline, tone = "This device accepts connections from the network", BAD
        summary = (f"{plural(count, 'program')} listening beyond this device. That is normal for sharing, "
                   "remote access or development servers; anything you do not recognize deserves a look.")
    elif result.state == "clear":
        headline, tone, summary = "Nothing is listening for outside connections", GOOD, "Every listening port accepts connections from this device only."
    else:
        headline, tone = "No exposed ports seen, with limited visibility", WARN
        summary = "Only the listeners this account is allowed to see were reviewed."
    rows = [Row("Ports reachable from the network", f"{count:,}", BAD if count else GOOD)]
    if total is not None:
        rows.append(Row("Ports open to this device only", f"{number(facts, 'local_only') or 0:,}"))
        rows.append(Row("Listening ports reviewed", f"{total:,}"))
    if facts.get("partial") is True:
        rows.append(Row("Visibility", "Limited to what this account can see", WARN))
    sections = [Section("Open ports", tuple(rows))]
    if exposed:
        sections.append(Section("Reachable from the network", tuple(
            Row(f"TCP {text_of(item.get('port'), 8)} on {text_of(item.get('host'), 64)}",
                " · ".join(filter(None, (text_of(item.get("program"), 80), f"PID {item['pid']}" if type(item.get("pid")) is int else "")))
                or "Program not visible to this account", BAD, strong=False) for item in exposed[:20])))
    elif count:
        sections.append(Section("Reachable from the network", finding_rows(result)))
    return headline, tone, summary, tuple(sections)


# -- Activity, file and response review --------------------------------------

# These reports can be copied to the clipboard. Render only known counters,
# statuses and app-authored descriptions. Keep raw evidence in local review.
_GUARD_SCOPE = {
    "botnet": ("Botnet indicators", "Processes checked",
               "The sample covers visible public TCP peers. Address contact alone cannot establish infection. "
               "Shared hosting and legitimate clients can produce similar activity."),
    "behavior": ("Mining signals", "Processes checked",
                 "CPU activity and NVIDIA compute contexts are sampled briefly. Device GPU use cannot be "
                 "attributed to one process. Heavy processing alone does not establish mining."),
    "scripts": ("Script review", "Files checked",
                "Static checks cover selected scripts and web files in Downloads and Desktop. "
                "The scanner reads file contents without running the scripts. Size and entry limits apply."),
    "persistence": ("Automatic launches", "Launch definitions checked",
                    "Selected tasks, launch agents, services and startup scripts depend on your platform "
                    "and permissions. Check the expected publisher before changing any launch entry."),
    "bandwidth": ("Traffic sample", "Processes checked",
                  "Transfer rates cover the entire device. A program’s share cannot be inferred from them. "
                  "Confirm whether you authorized a relay or file-sharing application."),
    "verification": ("Recent responses", "Targets checked",
                     "Checks up to 32 recorded targets at their original locations. Process checks cover "
                     "visible programs under this account. Run a fresh scan before taking further action."),
}


def _count_row(label, value, *, suffix="", warn=False):
    if type(value) is not int or not 0 <= value < 2 ** 63:
        return Row(label, "Unavailable", WARN)
    return Row(label, f"{value:,}{suffix}", WARN if warn else NEUTRAL)


def _guard_details(key, facts):
    def count(label, name, suffix=""):
        return _count_row(label, facts.get(name), suffix=suffix)

    rows = []
    if key in {"behavior", "botnet", "bandwidth"}:
        seconds = facts.get("seconds")
        if type(seconds) in (float, int) and 0 < seconds < 86400:
            rows.append(Row("Sample duration", f"{seconds:.2f} s"))
        else:
            rows.append(Row("Sample duration", "Unavailable", WARN))
    if key == "botnet":
        sources = facts.get("sources")
        sources = sources if isinstance(sources, dict) else {}
        rows.extend((count("Public TCP endpoints across processes", "public_connections"),
                     count("Processes with public TCP activity", "public_processes"),
                     count("Processes contacting many new peers", "broad_peers"),
                     count("Address matches grouped by process", "feed_matches")))
        total = number(facts, "indicators")
        rows.append(_count_row("Distinct addresses in current lists", total, warn=not total))
        for source, label in (("feodo", "Feodo Tracker"), ("et", "Emerging Threats")):
            value = sources.get(source)
            if value == "expired":
                rows.append(Row(label, "Expired", WARN))
            else:
                rows.append(_count_row(label, value, suffix=" addresses", warn=value == 0))
    elif key == "behavior":
        rows.append(count("Processes busy in both CPU intervals", "busy_cpu"))
        gpu = facts.get("gpu_state")
        status = "Sampled" if gpu == "sampled" else "Partial" if gpu == "partial" else "Unavailable"
        rows.append(Row("NVIDIA visibility", status, NEUTRAL if gpu == "sampled" else WARN))
        if gpu in ("sampled", "partial"):
            percent = number(facts, "gpu_percent")
            rows.append(_count_row("Highest reported GPU use", percent if percent is not None and percent <= 100 else None,
                                   suffix="%"))
            if gpu == "sampled" or number(facts, "gpu_processes"):
                rows.append(count("Processes with a compute context", "gpu_processes"))
    elif key == "bandwidth":
        rows.extend((count("Device upload", "sent_bps", " B/s"),
                     count("Device download", "received_bps", " B/s"),
                     count("Recognized relay processes", "proxy_processes")))
        value = facts.get("steady_upload")
        if type(value) is bool and number(facts, "sent_bps") is not None:
            rows.append(Row("Sustained device upload", "Observed" if value else "Below threshold"))
        else:
            rows.append(Row("Sustained device upload", "Unavailable", WARN))
    elif key in ("scripts", "persistence"):
        if key == "persistence":
            locations = number(facts, "locations")
            rows.extend((_count_row("Locations read", locations, warn=not locations),
                         count("Directory entries considered", "entries")))
        rows.extend((count("File contents read", "bytes", " bytes"),
                     count("Files eligible for manual response", "actionable")))
    else:
        rows.extend((count("Recorded targets", "receipts"), count("Absent at recheck", "absent"),
                     count("Original fingerprint seen again", "returned"),
                     count("Different file at the same path", "changed"),
                     count("Executable path seen without verification", "observed"),
                     count("Older targets outside retained history", "dropped")))
    return tuple(rows)


def guard_menu(key):
    def build(result, facts):
        subject, checked_label, scope = _GUARD_SCOPE[key]
        checked, matches, gaps = (value if type(value) is int and 0 <= value < 2 ** 63 else None
                                  for value in (facts.get("checked"), facts.get("matches"), facts.get("gaps")))
        if (key == "verification" and number(facts, "receipts") == gaps == 0
                and not result.findings and not checked and not matches):
            return ("No completed actions to verify yet", NEUTRAL,
                    "A successful stop, block, isolation or deletion creates a local record for a later check.",
                    (Section(subject, (Row("Recorded targets", "0"),), scope),))

        details = _guard_details(key, facts)
        counts = (_count_row(checked_label, checked), _count_row("Matches for review", matches, warn=bool(matches)),
                  _count_row("Coverage gaps", gaps, warn=bool(gaps)))
        limited = (facts.get("kind") != key or result.state not in ("clear", "review")
                   or any(row.tone == WARN for row in (*details, counts[0], counts[2]))
                   or matches is None)
        if key == "verification":
            unseen = any(number(facts, name) for name in ("observed", "changed", "returned"))
            if number(facts, "receipts") != checked or (not matches and (number(facts, "absent") != checked or unseen)):
                limited = True
        if key == "botnet" and number(facts, "feed_matches") and not matches:
            limited = True
        if key in ("scripts", "persistence") and not matches and number(facts, "actionable"):
            limited = True
        review = max(matches or 0, len(result.findings))
        sections = (Section(subject, counts, scope), Section("What the scanner measured", details))
        if review:
            headline = f"{subject} · {review:,} to review"
            tone = BAD if any(getattr(item, "tripwire", False) for item in result.findings) else WARN
            if not result.findings:
                summary = "Details are unavailable. Run a fresh scan to review these matches."
            elif key == "verification":
                summary = "This recheck is read-only. Open Review findings and run a fresh scan before acting."
            else:
                summary = "Open Review findings to examine the supporting evidence and decide what is expected."
            if result.findings and review > len(result.findings):
                summary += f" The report includes {plural(len(result.findings), 'observation')}."
            if limited:
                summary += " Some checks were incomplete."
        elif limited or not checked or result.state != "clear":
            headline, tone = f"{subject} · limited coverage", WARN
            summary = "Some checks could not be confirmed. Review the coverage below."
            if not limited and result.state == "clear" and checked == 0 and key in ("scripts", "persistence"):
                headline, tone = "No eligible files in the selected locations", NEUTRAL
                summary = "No file contents were checked in this scan."
        elif key == "verification":
            headline, tone = "Recorded targets absent at recheck", GOOD
            summary = "None of the recorded targets appeared at their original locations in this check."
        else:
            headline, tone = f"{subject} · no matches in this check", GOOD
            summary = "No matching indicators were found within the scope shown below."
        return headline, tone, summary, sections
    return build


# -- Optional tools and scanner packs ----------------------------------------

def files_menu(noun, found, clear, note):
    def build(result, facts):
        matches, files, skipped = len(result.findings), number(facts, "files"), number(facts, "skipped") or 0
        if matches:
            headline, tone, summary = found, BAD, f"{plural(matches, 'match', 'matches')} in Downloads and Desktop. {note}"
        elif result.state == "clear":
            headline, tone, summary = clear, GOOD, "Nothing matched in the files that were scanned."
        else:
            headline, tone, summary = "The file scan was limited", WARN, text_of(result.message)
        rows = [Row(noun, f"{matches:,}", BAD if matches else GOOD)]
        if files is not None:
            rows.append(Row("Files scanned in Downloads and Desktop", f"{files:,}"))
            rows.append(Row("Files or folders skipped by scan limits", f"{skipped:,}", WARN if skipped else NEUTRAL))
        sections = [Section("File scan", tuple(rows), "Up to 850 files of at most 24 MB each, three folders deep.")]
        if matches:
            sections.append(Section("Files to review", finding_rows(result)))
        return headline, tone, summary, tuple(sections)
    return build


def list_menu(found, clear, section, tone_when_found=BAD):
    def build(result, _facts):
        count = len(result.findings)
        if result.state in {"limited", "error", "cancelled"}:
            headline, tone, summary = "This scan needs a closer look", WARN, text_of(result.message)
        elif count and tone_when_found != NEUTRAL:
            headline, tone, summary = found, tone_when_found, text_of(result.message)
        else:
            headline, tone, summary = clear, GOOD, text_of(result.message)
        rows = finding_rows(result, tone=tone_when_found) or (Row("Nothing to list for this scan"),)
        return headline, tone, summary, (Section(section, rows),)
    return build


def pack_menu(result, facts):
    matches = len(result.findings)
    if matches:
        headline, tone, summary = "This rule pack matched something on this device", BAD, text_of(result.message)
    elif result.state == "clear":
        headline, tone, summary = "No rule in this pack matched", GOOD, text_of(result.message)
    else:
        headline, tone, summary = "The rule pack ran with limited visibility", WARN, text_of(result.message)
    rows = [Row("Rules that matched", f"{matches:,}", BAD if matches else GOOD)]
    if (rules := number(facts, "rules")) is not None:
        rows.append(Row("Rules evaluated", f"{rules:,}"))
    kinds = {"process_name": "program names", "process_sha256": "program fingerprints", "listen_port": "listening ports"}
    if isinstance(facts.get("types"), list) and facts["types"]:
        rows.append(Row("What its rules look at", ", ".join(kinds.get(kind, str(kind)) for kind in facts["types"][:6])))
    sections = [Section("Rule pack", tuple(rows))]
    if matches:
        sections.append(Section("Matches", finding_rows(result)))
    return headline, tone, summary, tuple(sections)


MENUS = {
    "zero": ("Have I been spied on?", (
        "Whether traces of known spyware are on this device, including mercenary spyware delivered by "
        "zero-click attacks that need no tap from you",
        "Which spyware families and how many published indicators it compared with this device",
        "Where it looked: browser records, file fingerprints, host and network trust settings, startup files and logs",
        "Open doors: settings and remote-access software that make spying easier",
        "Every place it could not check, so a gap is never mistaken for a clean result",
    ), zero_menu),
    "miner": ("Is something mining cryptocurrency here?", (
        "Running programs whose name or location matches a known cryptominer",
        "How many running programs could and could not be inspected",
        "Which miners can be stopped or blocked for this session",
    ), miner_menu),
    "behavior": ("Does recent activity suggest mining?", (
        "Busy processes with additional mining signals",
        "Whether NVIDIA usage and compute processes were visible",
    ), guard_menu("behavior")),
    "botnet": ("Did any connection show botnet indicators?", (
        "Matches against current public address lists",
        "Programs contacting many new peers in a short interval",
    ), guard_menu("botnet")),
    "bandwidth": ("Could a program be sharing my bandwidth?", (
        "Device upload and download rates during the sample",
        "Known relay programs and unusual patterns of public connections",
    ), guard_menu("bandwidth")),
    "scripts": ("Do local scripts show mining or bot activity?", (
        "Mining and bot indicators in selected scripts and web files",
        "Which matches are eligible for a confirmed file response",
    ), guard_menu("scripts")),
    "persistence": ("Could an automatic launch restart unwanted software?", (
        "Scheduled launches and service definitions with suspicious instructions",
        "How many locations were accessible and which checks were incomplete",
    ), guard_menu("persistence")),
    "verification": ("Did a previously removed target return?", (
        "Whether a stopped program or removed file appeared at its old location",
        "Exact fingerprint matches, replacements and unverified observations",
    ), guard_menu("verification")),
    "defender": ("Did Microsoft Defender find malware?", (
        "The outcome of a Windows quick scan",
        "Threats Defender recorded in the last hour and the files involved",
    ), defender_menu),
    "posture": ("Are this device’s built-in protections on?", (
        "Whether the firewall is on",
        "Whether the disk is encrypted (FileVault or BitLocker), so a lost device cannot be read",
        "Whether the system checks apps before they run (Gatekeeper on macOS)",
    ), posture_menu),
    "startup": ("What starts automatically with this device?", (
        "Scripts and script hosts set to run at sign-in",
        "Broken startup links left behind by removed software",
        "Each startup location it read and how many entries it holds",
    ), startup_menu),
    "network": ("What can reach this device over the network?", (
        "Ports that accept connections from other devices",
        "The program and process behind each exposed port, when visible",
        "How many ports are open to this device only",
    ), network_menu),
    "yara": ("Do my downloads match known malware signatures?", (
        "Files in Downloads and Desktop that match YARA Forge malware signatures",
        "How many files were scanned and how many were skipped by scan limits",
    ), files_menu("Files matching a malware signature", "Files match known malware signatures",
                  "No file matches a known malware signature",
                  "A signature match is a strong hint, not a verdict; check where the file came from.")),
    "clam": ("Do my downloads contain known malware?", (
        "Files in Downloads and Desktop that match ClamAV malware definitions",
        "How many files were scanned and how many were skipped by scan limits",
    ), files_menu("Files matching a malware definition", "ClamAV detected malware",
                  "ClamAV found no malware", "Isolate file and Delete file are in Review findings.")),
    "gitleaks": ("Are passwords or keys sitting in my files?", (
        "Files in Downloads and Desktop that contain something shaped like a password, token or private key",
        "The rule that matched and the line, never the secret itself",
    ), files_menu("Files with a possible secret", "Possible passwords or keys found in files",
                  "No exposed passwords or keys found",
                  "If a secret is real, change it where it is used; deleting the file does not revoke it.")),
    "osv": ("Does my project use vulnerable packages?", (
        "Known vulnerabilities in the packages listed in the selected lockfile",
        "The version that fixes each one, when published",
    ), list_menu("Vulnerable packages found", "No known vulnerable packages", "Advisories")),
    "osquery": ("What is running on this device?", (
        "The operating system and its version",
        "How many programs are running and how many ports are listening",
    ), list_menu("", "Device inventory read", "Inventory", NEUTRAL)),
    "hayabusa": ("Do my Windows logs show an attack?", (
        "Events in the selected exported Windows log that match attack detection rules",
        "When each event happened and how severe its rule is",
    ), list_menu("Suspicious events found in the log", "No suspicious events in the log", "Detections")),
    "lynis": ("How well is this system hardened?", (
        "Warnings and suggestions from a local hardening audit",
        "Settings an attacker could take advantage of, with the audit’s test code",
    ), list_menu("Hardening recommendations to review", "No hardening recommendations", "Recommendations", WARN)),
}
PACK_MENU = ("Did this rule pack match anything?", (
    "Running programs, program fingerprints or listening ports named by the pack’s rules",
    "How many rules were evaluated",
), pack_menu)


def menu_for(scanner, progress):
    """Build the report menu for one scanner from its latest progress."""
    question, reveals, builder = MENUS.get(scanner.key, PACK_MENU)
    result = progress.result if progress is not None else None
    state = progress.state if progress is not None else "waiting"
    findings = len(result.findings) if result else 0
    if result is None or state in {"waiting", "running", "unavailable", "cancelled", "error"}:
        headline, tone, summary = {
            "running": ("Scan in progress", NEUTRAL, text_of(progress.task) if progress else ""),
            "unavailable": ("Not available on this system", NEUTRAL, text_of(progress.task) if progress else ""),
            "cancelled": ("The scan was stopped before this scanner finished", WARN, "Run Scan again to get its report."),
            "error": ("This scanner could not finish", BAD, text_of(result.message if result else progress.task)),
        }.get(state, ("Not scanned yet", NEUTRAL, "Choose Run Scan to see what this scanner finds on this device."))
        return Menu(scanner.key, scanner.name, question, headline, tone, summary, reveals, findings=findings)
    facts = result.report if isinstance(result.report, dict) else {}
    try:
        headline, tone, summary, sections = builder(result, facts)
    except (AttributeError, KeyError, TypeError, ValueError):
        # A saved report this version cannot read still shows the scanner's result.
        headline, tone, summary = text_of(result.message) or "Scan finished", STATE_TONES.get(state, NEUTRAL), ""
        sections = (Section("Findings", finding_rows(result)),) if result.findings else ()
    links = HELP_LINKS if scanner.key == "zero" else ()
    return Menu(scanner.key, scanner.name, question, headline, tone, summary, reveals, sections, links, findings)
