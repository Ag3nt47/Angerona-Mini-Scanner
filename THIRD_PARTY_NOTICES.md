# Third-party notices

The AngeronaSuite theming, motion and measured progress components under
`mini_scanner/themeui` originate from AngeronaSuite commit
`c552a431d66a8bd806ec92f3ab386b324e3786a3`. Import paths and the small
standalone accessibility adapter were adapted for this application. The
original MIT license is included with that package.

The unmodified Zero Breach Toolkit release and its upstream license, attribution
notices, privacy information and catalog are included under
`mini_scanner/assets/zero_breach`. The engine is maintained by archivegenocide.com
and interplains. See the [toolkit source](https://github.com/interplains/Zero-Breach-Toolkit)
for its source and [bundled attribution](mini_scanner/assets/zero_breach/NOTICE)
for details.

Desktop packages use the dynamic PySide6, Shiboken and Qt libraries from
[Qt for Python](https://doc.qt.io/qtforpython-6/licenses.html). The exact release
is specified in `requirements.txt`. The corresponding source can be obtained
from the [Qt Project release archives](https://download.qt.io/official_releases/qt/)
and [PySide release source archives](https://download.qt.io/official_releases/QtForPython/).
The application also uses [psutil](https://github.com/giampaolo/psutil) under
BSD-3-Clause, Python under the [PSF license](https://docs.python.org/3/license.html),
and the [PyInstaller](https://pyinstaller.org/en/stable/license.html) bootloader
with the distribution exception described there.

Signal messaging uses a separately installed [signal-cli](https://github.com/AsamK/signal-cli).
Ask AI uses a separately installed local [Ollama](https://ollama.com/) service
and local model. Neither dependency is redistributed with Mini Scanner.

Optional local tools are obtained separately from [VirusTotal YARA-X](https://github.com/VirusTotal/yara-x),
[YARA Forge](https://github.com/YARAHQ/yara-forge), [Gitleaks](https://github.com/gitleaks/gitleaks),
and [Cisco Talos ClamAV](https://github.com/Cisco-Talos/clamav). Consult the release
and rule metadata for their respective licenses and notices.


Optional scanner downloads are supplied by [OSV-Scanner](https://github.com/google/osv-scanner),
[osquery](https://github.com/osquery/osquery),
[Hayabusa](https://github.com/Yamato-Security/hayabusa), and
[Lynis](https://cisofy.com/downloads/lynis/). These are managed as separate tools
and are governed by their respective upstream licenses.
