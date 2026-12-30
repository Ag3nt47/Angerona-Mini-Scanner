<p align="center"><img src="docs/demos/mini-scanner-intro.gif" width="960" alt="Angerona Mini Scanner — animated shield and radar sweep, with spyware, mining, botnet and host posture checks"></p>

# Angerona Mini Scanner

![Angerona Mini Scanner app icon](mini_scanner/assets/mini-scanner.png)

A desktop scanner for spyware, possible unauthorized mining, botnet indicators,
bandwidth sharing and host security posture. Use it independently or alongside
SpywareGuard. Hover over a control, scanner or finding for details.

**Version 1.3.0 on `main`** adds scheduled full scans, recovery from interrupted
updates and broader local file checks. The links below follow the latest published
release. Check the version on the release page before downloading.

**[Download Mini Scanner](https://github.com/Ag3nt47/Angerona-Mini-Scanner/releases/latest)** ·
**[AngeronaSuite](https://github.com/Ag3nt47/AngeronaSuite)**

![Mini Scanner dashboard ready to scan a local device](docs/demos/scan-center.png)

## Quick downloads

| Platform | Direct download |
| --- | --- |
| Windows x64 | [Single-file EXE](https://github.com/Ag3nt47/Angerona-Mini-Scanner/releases/latest/download/Angerona-Mini-Scanner-windows-x64.exe) · [Portable ZIP](https://github.com/Ag3nt47/Angerona-Mini-Scanner/releases/latest/download/Angerona-Mini-Scanner-windows-x64.zip) |
| macOS Apple silicon | [App ZIP](https://github.com/Ag3nt47/Angerona-Mini-Scanner/releases/latest/download/Angerona-Mini-Scanner-macos-arm64.zip) |
| macOS Intel | [App ZIP](https://github.com/Ag3nt47/Angerona-Mini-Scanner/releases/latest/download/Angerona-Mini-Scanner-macos-x64.zip) |
| Linux x64 | [Portable tar.gz](https://github.com/Ag3nt47/Angerona-Mini-Scanner/releases/latest/download/Angerona-Mini-Scanner-linux-x64.tar.gz) |

## Install and run

| Platform | Launch |
| --- | --- |
| macOS 12+ | Choose the Intel or Apple silicon ZIP, extract it, and drag **Angerona Mini Scanner.app** into Applications. |
| Windows 10 or 11 x64 | Open the single-file EXE, or extract the ZIP and open **AngeronaMiniScanner.exe** from the extracted folder. |
| Linux x64 | Extract the tarball and run **AngeronaMiniScanner** from the extracted folder. A graphical desktop and the Qt system libraries are required. |

The macOS packages use ad hoc signing and are not Apple-notarized. Windows
packages are unsigned. Use the packages published in this repository’s Releases.

Launch as your ordinary user. Choose **Run Scan** for all available scanners
or **Check now** for the [seven Tripwire checks](#tripwire-and-notifications). Each scanner
shows its overall completed stages and reports current-task progress when the
engine supplies a count. Pass, review, limited coverage and cancellation have
separate labels. The read-only activity feed beside the radar shows the current
scanner and collector as they report progress. A finished scan can still have
findings or coverage gaps. Zero Breach shows the number of browser records
checked during long scans. At the 45-minute limit it can preserve a partial
report on macOS and Linux.

## Set up hands-free scans

In **Scan Center → Schedule**, choose **When Mini Scanner opens**, **Daily**
or **Weekly**, then select **Save schedule**. Daily and weekly scans run when
first due, then 24 hours or 7 days after a full scan starts. Missed intervals
produce one catch-up scan. A manual or stopped full scan counts for the interval.

The app waits for 30 seconds without input and defers while other work, a
pending automatic restart, a dialog or a message draft needs attention.
Scheduling starts off and runs while the desktop app is open. It creates no
system service. **Tripwire** remains a separate five-minute check.

A scheduled scan uses the same available scanners as **Run Scan**. If you
configured an OSV lockfile, OSV receives dependency names and versions.
Windows Defender can act under its own policy. Mini Scanner leaves response
and system patch decisions to you.

## Scanners

| Scanner | Scope |
| --- | --- |
| Zero Breach | Offline checks for published indicators and contextual evidence from accessible local artifacts. |
| Crypto Miner Guard | Checks running process names and executable filenames against known miners. |
| Mining Behavior Guard | Looks for mining indicators alongside CPU activity, NVIDIA compute contexts or mining-specific options. GPU visibility depends on the driver and available tools. |
| Botnet Guard | Compares visible public TCP peers with current indicator lists and checks for unusual patterns of new connections. |
| Bandwidth Guard | Shows device-wide upload and download rates, known relay programs with public connections and unusual upload patterns. |
| Script Guard | Reads selected scripts and web files in Downloads and Desktop for mining and bot indicators without executing them. |
| Persistence Audit | Inspects selected Windows task and startup files, macOS launch definitions, or Linux service, autostart and cron files for suspicious launches. |
| Remediation Verification | Rechecks recently stopped processes and removed files at their original locations. The card stays idle until there is an action to verify. |
| Microsoft Defender | Windows quick scan and recent Protection history, subject to Windows permissions and configured threat-response policy. |
| System Posture | Visible firewall and platform protections, including FileVault and Gatekeeper on macOS and BitLocker on Windows. |
| Startup Audit | Selected startup folders, macOS launch items, Windows Run entries or Linux autostart and user-service locations. |
| Network Exposure | Local TCP listening sockets, including listeners bound outside loopback. Visibility can be limited by the OS. |
| YARA-X (optional) | Local file matches against YARA Forge Core signatures in Downloads and Desktop. |
| Gitleaks (optional) | Potential exposed credentials in local Downloads and Desktop files. Results contain rule IDs and locations. |
| OSV-Scanner (optional) | Checks a selected lockfile against OSV advisories. The OSV service receives package names and versions. |
| osquery (optional) | Read-only local OS, process, and listening-port inventory. |
| Hayabusa (optional) | Analyzes one selected exported Windows EVTX file locally on Windows, macOS, or Linux. |
| Lynis (optional) | Runs local macOS and Linux hardening audits under the current user's permissions. |
| ClamAV (optional) | Local malware signature matches once the engine and current definitions are installed. |

## Tripwire and notifications

**Check now** runs Crypto Miner Guard, Mining Behavior Guard, Botnet Guard,
Bandwidth Guard, Script Guard, Persistence Audit and Remediation Verification.
Turn on **Tripwire** to repeat these checks every five minutes while the desktop
app is open. It starts off, remembers your choice and yields to **Run Scan**.

- **Review alerts** opens the stronger indicators retained in the current
  session. A full scan can raise an in-app warning even with Tripwire off.
  Use **Review findings** for the broader results. Tripwire never removes a
  target automatically.
- Unresolved warnings remain visible across restarts. With Tripwire on, supported
  desktops can also show a generic notification at most once every 15 minutes
  while a warning remains. The notification contains no target details.
- A warning clears after two complete checks of that scanner at least a minute
  apart find no matches. A gap or missing required source interrupts this
  sequence. Turning Tripwire off stops its timer and notifications. Reopening
  a saved scan does not clear a warning.

## Scanner menus

Open a scanner card to see what it checked, its findings and coverage gaps.
A pass applies to the visible sample. A shared address, a busy GPU or high
upload volume alone cannot prove infection. Transfer rates cover the whole
device. Confirm whether you authorized the program before taking action.

The Zero Breach menu shows how many published spyware indicators matched, the
spyware families it compared against (mercenary spyware delivered by
zero-click and one-click attacks is listed separately), each place it looked
with its result, settings that make spying easier, and every place it could
not check. A scan with no matches means no *known* indicators were found
in the places it could read. The menu links to the Access Now Digital Security Helpline and the
Amnesty International Security Lab.

![Synthetic Zero Breach menu with matched indicators](docs/demos/scanner-menu.png)

**Review findings** in a menu opens that scanner's findings with their
response actions. **Copy report** copies the menu as plain text.

## Review and respond

1. Open **Review findings** and inspect the reason, process ID, file path
   and fingerprint when available. **File tree** shows the full location.
   Open the app as your ordinary user and wait for the full scan to finish.
2. **Kill process** stops an eligible, revalidated same-user process.
   **Block miner** or **Block executable** also watches for the same executable
   fingerprint and attempts to stop a matching restart for this desktop session.
   A matching process name alone does not authorize blocking.
3. **Isolate file** moves an eligible user file into private quarantine with
   its original path and SHA-256 receipt. **Delete file** permanently removes a
   revalidated file. Prefer isolation if you may need the file for investigation.
4. After a successful response, **Remediation Verification** checks the latest
   32 recorded targets. It distinguishes absent targets, original fingerprints,
   different files at the same path and unverifiable results. Check again after
   a restart. A recheck cannot authorize another action or prove complete removal.

Botnet, mining behavior and bandwidth responses need individual confirmation
that use is unauthorized. **Kill / remove all…** excludes those three checks.
Address matches alone, protected files, incomplete identities, custom pack
matches and verification records stay review-only. Review related launch
entries and installed software separately.

**Suggest patch** gives guidance specific to the scanner. **Ask AI** uses a
local Ollama model on loopback when available. It submits the platform and
finding category. Paths, PIDs and raw finding details stay in Mini Scanner.
Guidance is displayed for review.

![Synthetic finding with the reason, PID, path and response actions](docs/demos/finding-review.png)

[See a scan in progress](docs/demos/scan-activity.png) ·
[See a completed scan](docs/demos/scan-results.png) ·
[See the full-path file tree](docs/demos/finding-file-tree.png) ·
[See the Add tool menu](docs/demos/add-tool.png) ·
[See a hover description](docs/demos/hover-description.png) ·
[See GitHub update progress](docs/demos/tool-updates.png) ·
[See Signal messaging](docs/demos/signal.png)

All demos use synthetic findings and messages.

## Patch Preview

Open **Patch Preview** to check Apple Software Update, Windows Update, or signed
Debian/Ubuntu APT security channels. The panel shows the exact offered update,
its source, available version and size, and the restart information supplied by
the provider. **Approve selected patch** confirms one update and rechecks its
identity before invoking the system installer. Administrator prompts remain
under OS control. The result is recorded in **Patch history**.

**Dependency advisories** shows fixed versions reported by OSV for the selected
lockfile. **Tools & updates → Scan inputs** selects that lockfile or the EVTX file
used by Hayabusa. Project package changes are made through the project's
package manager.

![Synthetic Patch Preview showing the exact macOS update selected for review](docs/demos/patch-preview.png)

## Angerona and Signal

From updated AngeronaSuite, open **SpywareGuard → Mini Scanner** and choose
**Run Mini Scan** to run the companion engines headlessly. Angerona shows
per-scanner progress and redacted counts. **Open Mini Scanner** opens the
desktop interface, which can load the most recent headless or standalone review.
Use **Locate Mini Scanner** if Angerona cannot find the executable.

In the standalone app, open **Signal**, select an installed `signal-cli`,
enter an account already registered with or linked to it, and click **Connect**.
Send and receive text, or insert a scan summary and review it before sending.
The panel does not handle attachments, and incoming messages cannot trigger
scans or response actions.

## Definitions and automatic downloads

At startup and every four hours while open, the desktop app checks for updates
and downloads the public [Feodo Tracker](https://feodotracker.abuse.ch/) and
[Emerging Threats](https://rules.emergingthreats.net/) address lists over HTTPS.
This happens even with Tripwire off. Matching happens locally. The updater
sends no process or connection inventory and never probes listed addresses.

Watch **Definitions** for progress or open **Tools & updates** for recent
notifications. **Check for updates** retries the downloads. Mini Scanner
validates format, size and freshness before replacing each cached list. A
failed refresh can leave a usable cache. A list expires after 24 hours without
a successful check or seven days from publication. Check **Botnet Guard** for
source availability. A headless scan uses the local cache.

## GitHub tools and updates

**Add tool / scan** opens a menu with curated tools and a repository field for
custom packs. Use **Check GitHub** to preview a release, its asset sizes, and
digests. Click anywhere on a row in **Tools & updates** to open its details. Use **Download & install** to
activate a curated scanner or custom pack. The Lynis GitHub release tag is
matched to the SHA-256 published by CISOfy. The ClamAV entry opens its official distribution page. Mini Scanner
can discover an existing ClamAV installation and its definitions.

Custom GitHub scanner packs use a stable release asset named
`angerona-scan-pack.json` with a published SHA-256 digest. Mini Scanner validates
the digest and schema before activation.

```json
{
  "schema": 1,
  "name": "Local indicator pack",
  "rules": [
    {"type": "process_name", "value": "example-agent", "title": "Example process observed"},
    {"type": "listen_port", "value": "8080", "title": "Review local service listener"}
  ]
}
```

A pack can match exact process names, process file SHA-256 values and local
listening ports. It is declarative and has no command execution or response
permissions. Mini Scanner checks GitHub at startup and every four hours while
open. Installed curated scanners and packs update automatically after verification.
The desktop app also checks the same GitHub release channel. For writable packaged
installations, it downloads, verifies and stages a compatible release without
being asked. Once the update is ready and the app has been idle for a few
seconds, Mini Scanner shows a ten-second countdown, restarts, installs the
update and reopens. A click or key press postpones the restart, and it waits
for a running scan, update or patch, an open dialog, or an unsent Signal
draft. Each downloaded package gets one automatic restart. If installation
fails, Mini Scanner attempts to restore and reopen the original app only if
its fingerprint still matches. Turn **Install updates
automatically** off in **Tools & updates** to install on exit.
**Restart to update** applies a verified update once active work has finished
and there is no unsent draft. Transient desktop update requests retry after
2 and 8 seconds. A damaged staged copy is downloaded and verified again.
A failed restart request keeps the current window open. After replacement,
the updater checks that the app loads its desktop dependencies and reports
the expected version before discarding the backup. Source checkouts
or installs in protected folders display the release
link for manual installation. Microsoft Defender follows Windows Security.

Scanner cards identify missing requirements that prevent a scan. Open
**Tools & updates** for details. The updater downloads and verifies missing
or changed files for installed curated tools. If ClamAV lacks a signature
database, its own updater (`freshclam`) retrieves one and checks the publisher's
signature. ClamAV itself is an optional manual install. Select a lockfile
or event log if you use OSV-Scanner or Hayabusa. Run Zero Breach as your
ordinary user.

## Scan performance

Mining Behavior Guard, Botnet Guard and Bandwidth Guard share two short
sampling intervals. The scanner can inspect selected same-user program
arguments locally for mining signals. Reports from these checks exclude raw
arguments and remote addresses. Other checks reuse process, listener and file inventories
within each run. Tripwire uses at most two scan workers. A full scan uses up to
eight. Cancelling a scan leaves a separately confirmed executable block active.

Script Guard checks up to 192 files and Persistence Audit up to 576 launch
definitions. Each limits reads to 256 KiB per file and 6 MiB overall.
These file counts and total byte limits increased by 50% from 1.2.3.
Script Guard now checks 33 extensions, up from 22. The new review-only
formats are `.jsx`, `.ts`, `.tsx`, `.mts`, `.cts`, `.vue`, `.svelte`, `.astro`,
`.es6`, `.xhtml` and `.svg`. Original formats have first use of the budget.
The new formats cannot trigger a block, a Tripwire alert or a removal action. Short
samples can miss intermittent activity. Permissions, unsupported GPU telemetry,
scan limits and unavailable lists can leave gaps. Use the scanner menus to see
the scope before concluding that a threat is gone.

Run `python -m scripts.benchmark_scans` from a source checkout with the
runtime dependencies installed. It reports median elapsed time and parent
CPU time over seven runs for synthetic rule packs, offscreen desktop updates,
a short child process, static checks and local report storage.

| Synthetic workload | 1.2.3 | 1.3.0 | Throughput |
| --- | ---: | ---: | ---: |
| 120 scripts | 309.64 ms | 90.56 ms | 3.42× |
| 300 launch definitions | 256.18 ms | 106.89 ms | 2.40× |
| Save 550 local findings | 15.03 ms | 4.20 ms | 3.58× |

These are medians from seven paired runs on Linux x64 with Python 3.12.
The same fixtures ran on the previous code (`a699836`) and the new code after
warm-up, alternating the order. Each static check found all 12 expected matches
with no gaps. Timings exclude full antivirus scans, screen painting and GPU
performance. Detection rates and whole-device scan times will vary.

## Storage and cleanup

Zero Breach works on private copies of locked browser databases, so a scan
needs at least 3 GB of free disk space and may use up to 2 GB of temporary
storage while it runs.

Scanner workspaces, transient logs, and partially prepared downloads are
removed when their operations finish. At startup, Mini Scanner also clears
its own interrupted work and downloads that are at least 48 hours old.
**Tools & updates → Clean temporary files** runs that cleanup and clears the
bounded session activity log. This keeps the latest detailed review, quarantined
files, receipts and cached definitions. The verification history stores relative
file locations, hashed process paths and available fingerprints. Tripwire saves
its setting and unresolved scanner and source IDs separately. Treat the local
review and receipts as private because they can include paths and identifiers.

## Build from source

Use Python 3.11. Run the build on the platform you plan to distribute.

```sh
python -m pip install -r requirements-build.txt
python launcher.py
python scripts/build.py
python scripts/smoke_package.py
```

The app keeps the latest detailed scan review and quarantine in its private
user data directory. See the [shared hover and tooltip theme](https://github.com/Ag3nt47/UI-Design-Bundle/tree/main/projects/angerona/reusable),
[third-party notices](THIRD_PARTY_NOTICES.md) and the
[bundled Zero Breach privacy documentation](mini_scanner/assets/zero_breach/PRIVACY.md).
