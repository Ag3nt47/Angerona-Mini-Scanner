# Angerona Mini Scanner

![Angerona Mini Scanner app icon](mini_scanner/assets/mini-scanner.png)

A standalone desktop scanner for local spyware indicators, cryptomining
processes, malware detections and host security posture. It uses Angerona’s
ThemeUI and works independently or as a companion to SpywareGuard. Hover over
a control, scanner, or finding to see its description.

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

Choose **Run Scan** to start the available scanners in parallel. Each scanner
shows its overall completed stages and reports current-task progress when the
engine supplies a count. Pass, review, limited coverage and cancellation have
separate labels. The read-only activity feed beside the radar shows the current
scanner and collector as they report progress. A finished scan can still have
findings or coverage gaps. Zero Breach shows the number of browser records
checked during long scans. Its time limit is 45 minutes; at the limit it can
preserve a partial report on macOS and Linux.

## Scanners

| Scanner | Scope |
| --- | --- |
| Zero Breach | Offline checks for published indicators and contextual evidence from accessible local artifacts. |
| Crypto Miner Guard | Recognized mining process names and executable paths. Confirmed blocking watches the exact executable fingerprint during the desktop session. |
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

## Scanner menus

Click anywhere on a scanner card to open that scanner's own report menu. Each
menu answers one question in plain language, lists what the scanner reveals,
and shows what it looked at, what it found and what it could not check.

| Scanner | Question its menu answers |
| --- | --- |
| Zero Breach | Have I been spied on? |
| Crypto Miner Guard | Is something mining on this device? |
| Microsoft Defender | Has Windows caught malware? |
| System Posture | Are the built-in protections on? |
| Startup Audit | What starts by itself? |
| Network Exposure | What can reach this device over the network? |

Optional tools and scanner packs have menus of their own.

The Zero Breach menu shows how many published spyware indicators matched, the
spyware families it compared against (mercenary spyware delivered by
zero-click and one-click attacks is listed separately), each place it looked
with its result, settings that make spying easier, and every place it could
not check. A match is evidence to review, not proof of infection. A scan with
no matches means no *known* indicators were found in the places it could
read; it is not a clean bill of health, and an unchecked place is never shown
as clean. The menu links to the Access Now Digital Security Helpline and the
Amnesty International Security Lab.

![Synthetic Zero Breach menu with matched indicators](docs/demos/scanner-menu.png)

**Review findings** in a menu opens that scanner's findings with their
response actions. **Copy report** copies the menu as plain text.

## Review and respond

Open **Review findings** for all results, or open a scanner's menu and choose
**Review findings** there for that scanner alone.
Each row identifies the reporting scanner by name and icon. The review shows the
reason, PID, suspect path and file fingerprint when available. **File tree**
shows the full location and directory hierarchy for the selected finding. **Kill process** and **Block miner** apply to verified same-user
miner processes. **Isolate file** moves an eligible user-owned file into the
private quarantine with its original path and SHA-256 receipt. **Delete file**
permanently deletes a revalidated file. **Kill / remove all…** lets you choose
and confirm a bulk action for eligible targets in the current review. Protected
paths, third-party rule matches, references and incomplete identities remain
review-only.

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
draft. Each downloaded package gets one automatic restart; if its install
fails, the installed version reopens and reports why. Turn **Install updates
automatically** off in **Tools & updates** to install on exit instead;
**Restart to update** applies a verified update at any time. Source checkouts
or installs in protected folders display the release
link for manual installation. Microsoft Defender follows Windows Security.

Every scanner's requirements are checked before it runs. A scanner that lacks
one does not start; its card names what is missing, and the tool's details in
**Tools & updates** list each requirement with its state. The same update
check installs what Mini Scanner can supply itself: a curated scanner whose
files are missing or no longer match their verified download is downloaded
and verified again, and an installed ClamAV with no signature database gets
one from ClamAV's own updater (`freshclam`), which checks the publisher's
signature. What only you can supply stays yours to choose: an ordinary-user
session for Zero Breach, a lockfile or event log to scan, ClamAV itself.

## Scan performance

Within a scan, Crypto Miner Guard and Network Exposure share their process
and TCP listener inventories with local rule packs. Packs that check file
fingerprints also share one bounded pass over the executables. Each pack
still verifies its own rules and reports gaps. The next scan collects fresh
inventories. Cancelling a scan leaves any confirmed miner watch active for
the rest of the desktop session.

Run `python -m scripts.benchmark_scans` from a source checkout with the
runtime dependencies installed. It reports median elapsed time and parent
CPU time over seven runs for synthetic rule packs, offscreen desktop updates
and a short child process. These timings exclude full antivirus scans,
screen painting and GPU performance.

## Storage and cleanup

Zero Breach works on private copies of locked browser databases, so a scan
needs at least 3 GB of free disk space and may use up to 2 GB of temporary
storage while it runs.

Scanner workspaces, transient logs, and partially prepared downloads are
removed when their operations finish. At startup, Mini Scanner also clears
its own interrupted work and downloads that are at least 48 hours old.
**Tools & updates → Clean temporary files** runs that cleanup and clears the
bounded session activity log. The latest review and quarantine receipts are
kept for inspection.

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
