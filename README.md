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
findings or coverage gaps.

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
| ClamAV (optional) | Local malware signature matches once the engine and current definitions are installed. |

## Review and respond

Open **Review findings** for all results, or click anywhere on a scanner card to open its details.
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
digests. Click anywhere on a row in **Tools & updates** to open its details. Use **Download & install** to activate validated YARA-X, Gitleaks, or a
custom pack. The ClamAV entry opens its official distribution page. Mini Scanner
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
open. Supported Zero Breach, YARA-X, YARA Forge, Gitleaks, and installed packs update
automatically after validation. The Tools page shows each update notification and its
download and activation percentages. Built-in scanners follow the app’s
release channel, and Microsoft Defender follows Windows Security.

## Storage and cleanup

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
