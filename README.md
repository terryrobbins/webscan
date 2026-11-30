# WebScan

A browser-based tool for finding web hosts during authorized network assessments. It runs a small server on 127.0.0.1 only and needs nothing but the Python standard library (3.10 or newer is what the automated tests target).

**Only scan networks and hosts you own or have written permission to test.**

## Run

Keep all the `.py` files, `ui.html` and `vulndb.sqlite` in one folder.

    python webscan_app.py                  # opens your browser
    python webscan_app.py --no-browser     # prints a link instead

Scans are saved in `~/WebScan/scans` (Windows: `%USERPROFILE%\WebScan\scans`). Use **Quit** (top right) or Ctrl+C to stop. Closing the browser tab does not stop it. Screenshots need Chrome, Edge or Chromium.

Running WebScan again while it is running does not start a second copy: it opens (or prints) a new link to the first one.

## Local access

Other users of the same computer can reach 127.0.0.1, so loading the page is not enough to control WebScan.

- The page contains no secret. A browser gets access only through a **launch link** that works once. Links the app opens itself last 1 minute; printed links last 10 minutes.
- The browser then keeps an access token for that address. It stops working when WebScan quits.
- So a later launch can find the running copy, WebScan writes a key to `~/WebScan/instance.json`, readable only by you (file mode 600 and folder mode 700 on Linux; your user-profile permissions on Windows). The running copy must prove it has that key before a link is opened.

If the page says **WebScan is locked**, open it from the shortcut, or run it again, to get a new link. A bookmark works only while the same run of WebScan is active.

Limits: this does not protect against software running as you or against an administrator. When WebScan opens a browser, the link can appear in the process list; on a shared Linux machine, other users may see it and could try to use it before your browser does. There, use `--no-browser` and paste the link yourself. If your browser then shows the locked page, quit WebScan and start it again. Traffic on 127.0.0.1 is plain HTTP.

### Remote machine over SSH

    python3 webscan_app.py --no-browser                          # on the remote machine
    ssh -L 8765:127.0.0.1:8765 user@remote                       # on your computer

Open the printed link on your computer. If it shows a port other than 8765, use that number on both sides of `-L`. Run the first command again for a new link.

## What a scan does

For each target it connects to each web port, sends one `GET /`, and keeps responses with a status code you selected. For hosts that answered, it then checks the port groups that are on, using TCP connects. Each address is scanned once, even if scope lines overlap.

A port is listed as open when the TCP connection succeeds. Port names such as "SSH" are labels for the port number, not proof of what is running. UDP is not checked.

| Setting | Default |
|---|---|
| Common ports | on |
| OT / ICS ports | **off** |
| Remote access, database and custom ports | off |
| Service greetings | off |
| Screenshots | off |
| Show all web ports | off |
| Port checks at once per host | 1 |

A group that is off is not checked. Its ports are contacted only if they are also in the web port list or in a group that is on. Do not put OT ports in the web port list: that sends them a web request.

**Service greetings** listens for up to 2 seconds on open ports in the groups that are on, and sends nothing. It records the first line a service announces (SSH, FTP and mail servers usually do). It is never used on a port in the OT list or on a port already tried as a web port. A greeting is only what the service says about itself.

Raising **Port checks at once per host** is faster when ports do not answer, but opens more connections to each device at once. Keep it at 1 for OT equipment and other fragile devices.

Pressing **Stop** ends web probing. Hosts that already have a result still finish their port checks, so stopping can take a little while with long port lists.

## Results

**Web hosts** counts IP addresses; **Web endpoints** counts result rows. The table draws 1,000 rows at a time; search, sorting and exports use all rows.

**Web ports without a result** lists why: no connection, no reply, not valid HTTP, TLS failure, or a status you did not select. The list holds up to 5,000 entries (at most 1,250 for ports that never connected), shows 500, and is not saved or exported.

Port columns follow what the shown scan checked, not the current settings. The CSV's `checked` column lists those groups, so an empty port cell in a checked group means none were open. CSVs from earlier versions have no `checked` column and are read as having checked Common and OT ports. Comparisons only compare a port group that both scans checked; greetings are not compared.

Titles, server names and greetings come from scanned hosts and are untrusted. If you open a raw CSV in a spreadsheet, a value starting with `=`, `+`, `-` or `@` can run as a formula.

## Findings: CVEs and ATT&CK codes

The **Findings** tab checks a saved scan against `vulndb.sqlite`. It works offline and sends nothing. Matches come from the local database, and CVE descriptions are NVD's own text.

- **Software versions:** read from `Server` headers and service greetings, then compared with NVD version ranges. Matches are marked when CISA lists them as known exploited, and show CVSS and EPSS scores. Turn on **Service greetings** to see versions of services such as SSH and FTP. Only the products listed on the page are recognised.
- **Open ports and web services:** linked to ATT&CK techniques (T codes) and mitigations (M codes).

### The table

Each row is one CVE for one software version, or one kind of open port. Cards above the table count findings for each ATT&CK tactic, such as Initial Access (TA0001) or Lateral Movement (TA0008); click one to filter. A finding can count under more than one tactic. You can also search, filter by what it could give or by type, show only known exploited CVEs, or hide doubtful ones (needs conditions, borderline version or low confidence). Click a column to sort and a row for details.

The **#** column is the default order: **highest CVSS score first, then highest EPSS** among equal scores. Rows with no score, such as open ports, come last; use the type filter to see them on their own. Older CVEs have version 2 CVSS scores, which are not strictly comparable with version 3. Known exploited CVEs are flagged but do not jump the order.

**Export the table as shown** saves the rows on screen, in the same order, as Excel, an HTML report or CSV. The first ten columns match the screen; mitigations, reasons, confidence, descriptions and evidence follow. The CSV lists every address. Excel lists up to 200 and the HTML report up to 50 per row. The HTML and Excel exports also record the filters used.

### What a CVE could give

NVD and MITRE do not map these CVEs to techniques. **WebScan estimates this from the CVSS score**, then takes each technique's tactic from ATT&CK.

| What it could give | When | Technique |
|---|---|---|
| Could give initial access | over the network, no sign-in or user action, high effect on confidentiality and integrity | T1190 if reached from outside, T1210 from inside |
| Could allow lateral movement | the same high effect, but needs an account or the same network segment | T1210 |
| Could raise privileges | local access with a high effect | T1068 |
| Could disrupt service | only availability is affected, over the network or from the same segment | T1499.004 |
| Not mapped: needs review | the score does not show it: needs user action, data exposure or tampering only, an older score that is too coarse, or no score | none |

**This estimate can be wrong.** A score says nothing about which part of a product is affected. OpenSSH descriptions that clearly point to a client tool are left unmapped, but this check is based on wording and covers only OpenSSH. **Not mapped does not mean harmless.** Many older CVEs and data-leak flaws are there. For open ports, "could give initial access" also depends on whether an outsider can reach them, which the scan cannot tell.

**Every match is possible and unverified.** A banner can be wrong or hidden. Linux distributions and vendors often fix flaws without changing the version number. Many CVEs need a certain setting, module or operating system, so read the description. **No match does not mean safe.**

| Label | Meaning |
|---|---|
| medium confidence | the version came from a banner (the highest level WebScan gives) |
| low confidence | a distributor or vendor build, or a product whose banner does not show the patch level |
| needs conditions | NVD says something else is also required |
| borderline version | an OpenSSH range does not say which patch level it means |
| not compared | the version is too vague |

"Needs conditions" comes from NVD's structured data; a CVE without it can still have conditions. Entries where NVD names no version are left out. The choice of codes for each port is also WebScan's own rule. When the database is built, every technique and mitigation pairing is checked against ATT&CK.

On the command line, `--findings` prints a summary and `--findings-out FILE` saves the full table as `.csv`, `.xlsx` or `.html`. The scan result reports do not include findings. Findings are recalculated each time, so an updated database also applies to old scans.

### Update the database

It is a snapshot. The app shows its build date and warns after 30 days. From the source folder:

    python tools/build_vulndb.py                                   # replaces vulndb.sqlite here
    python tools/build_vulndb.py -o ~/WebScan/vulndb.sqlite        # for an installed .exe

The second form updates the `.exe` without rebuilding it; WebScan uses whichever database has the newer build date. The build takes several minutes and downloads from NVD, CISA, FIRST and MITRE. It sends only public product names and CVE IDs, never scan data. Those services see your public IP address. For an offline network, build elsewhere and copy the file. Only use a database from a source you trust.

To recognise another product, add it to `PRODUCTS` in `webscan_products.py` and rebuild.

### Data sources and notices

- This product uses data from the NVD API but is not endorsed or certified by the NVD.
- Known exploited vulnerabilities: CISA KEV catalog.
- Exploit Prediction Scoring System (EPSS) data: FIRST.org, https://www.first.org/epss/
- MITRE ATT&CK®: © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. Terms: https://attack.mitre.org/resources/legal-and-branding/terms-of-use/

## Command line

    python webscan_cli.py 192.0.2.10
    python webscan_cli.py -s scope.txt -e exclude.txt --all-ports --codes 200,401,403 -o results.csv
    python webscan_cli.py 192.0.2.10 --checks common,remote --greetings --show-misses
    python webscan_cli.py 192.0.2.10 --greetings --findings --findings-out findings.xlsx
    python webscan_cli.py --help

Defaults match the app: only Common ports, no greetings, no screenshots. A mistyped scope or exclusion line stops the scan before it starts, and scans over 65,536 targets need `--yes`. Ctrl+C stops and keeps results. Exit codes: 0 finished, 1 error, 2 bad arguments, 130 stopped. Scans also appear in the app's History. The command line needs the source files; the windowed `.exe` does not include it.

## Files

| File | Purpose |
|---|---|
| `webscan_app.py` | local web server and entry point |
| `webscan_cli.py` | command-line scanning |
| `webscan_auth.py` | who may control the app |
| `webscan_config.py` | version, defaults and the list of port groups |
| `webscan_targets.py` | scope, exclusions and port lists |
| `webscan_net.py` | TCP and HTTP checks, greetings, banner and TLS details |
| `webscan_job.py` | running a scan |
| `webscan_results.py` | CSV, saved scans, comparison |
| `webscan_shots.py` | screenshots |
| `webscan_export.py` | HTML and Excel reports |
| `webscan_vulns.py` | matching banners and ports to CVEs and ATT&CK codes |
| `webscan_products.py` | recognised products and exposure rules |
| `vulndb.sqlite` | the CVE and ATT&CK database |
| `tools/build_vulndb.py` | rebuilds the database |
| `ui.html` | the interface |

To add a port group, add an entry to `CHECK_GROUPS` in `webscan_config.py`.

## Test

    python -m unittest discover -s tests

Tests use only 127.0.0.1. The HTTPS tests make a temporary certificate and are skipped unless the `cryptography` package is installed. GitHub Actions runs the tests on Windows and Linux.

## Build the Windows .exe

On Windows, from this folder, with PyInstaller installed:

    python -m PyInstaller --onefile --windowed --name WebScan --icon webscan.ico --add-data "ui.html;." --add-data "vulndb.sqlite;." --paths . webscan_app.py

The result is unsigned. Managed computers may block it; get IT approval or have it signed. Do not work around the block.

## What else is in this repository

| Folder | Contents |
|---|---|
| `release/` | `WebScan.exe` and `WebScanDemo.exe` (version 1.0) |
| `docs/` | Quick guide and screenshots. Some development screenshots show earlier versions. |
| `demo/` | Source for the one-click demo. It uses the decoys in `testservers_vuln/`. |
| `testservers_vuln/` | Fake services that only announce old version numbers. None are vulnerable. |
| `testservers/` | Plain sample web pages for testing. |
| `old_versions/` | Earlier copies kept for reference. Their version numbers predate the 1.0 numbering. |
| `saved_scans/` | Test scans of this computer only (127.0.0.1). |

Both programs in `release/` are unsigned. Get IT approval or signing before using them on a
managed computer. Do not try to get around a security block.
