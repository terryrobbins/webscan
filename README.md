# WebScan

A browser-based tool for finding web hosts during authorized network assessments. It runs a small server on 127.0.0.1 only and needs nothing but the Python standard library (3.10 or newer is what the automated tests target).

**Only scan networks and hosts you own or have written permission to test.**

## Install

Download the program for your computer. It needs no Python. All downloads are also on the [Releases page](https://github.com/terryrobbins/webscan/releases/latest).

| | WebScan | Demo (safe practice targets on your own computer) |
|---|---|---|
| **Windows** | [WebScan.exe](https://github.com/terryrobbins/webscan/releases/latest/download/WebScan.exe) | [WebScanDemo.exe](https://github.com/terryrobbins/webscan/releases/latest/download/WebScanDemo.exe) |
| **Linux** (Kali, Debian, Ubuntu and others) | [WebScan-linux](https://github.com/terryrobbins/webscan/releases/latest/download/WebScan-linux) | [WebScanDemo-linux](https://github.com/terryrobbins/webscan/releases/latest/download/WebScanDemo-linux) |

Screenshots of web pages also need Chrome, Edge or Chromium; everything else works without them.

### Windows

Double-click `WebScan.exe`. It opens WebScan in your browser.

The programs are unsigned, so Windows SmartScreen may warn before the first run. On a managed computer, get IT approval instead of working around a block.

### Linux (Kali, Debian, Ubuntu and others)

A downloaded file is not runnable until you allow it:

    chmod +x WebScan-linux
    ./WebScan-linux                        # opens your browser

Or from a terminal, in one go:

    curl -LO https://github.com/terryrobbins/webscan/releases/latest/download/WebScan-linux
    chmod +x WebScan-linux && ./WebScan-linux

For screenshots: `sudo apt install chromium`. The same programs are also in this repo's `release/` folder.

### macOS (or any system, from source)

There is no ready-made macOS program. Install Python 3.10 or newer (python.org or `brew install python`), then:

    git clone https://github.com/terryrobbins/webscan.git
    cd webscan
    python3 webscan_app.py

On macOS, screenshots work only if Chrome or Chromium can be started from the terminal as `google-chrome` or `chromium`.

## Run

    ./release/WebScan-linux --no-browser   # prints a link instead of opening the browser
    python3 webscan_app.py --no-browser    # the same, from source

From source, keep all the `.py` files, `ui.html` and `vulndb.sqlite` in one folder.

Scans are saved in `~/WebScan/scans` (Windows: `%USERPROFILE%\WebScan\scans`). Use **Quit** (top right) or Ctrl+C to stop. Closing the browser tab does not stop it.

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

## Targets

One per line. `#` starts a comment.

| Line | Web ports tried |
|---|---|
| `192.0.2.10`, `198.51.100.0/24`, `host.example.com` | the web port list |
| `http://host.example.com`, `https://192.0.2.10/path` (no port) | the web port list; the path and scheme are not used |
| `host.example.com:8081`, `192.0.2.10:9443` | only that port |
| `https://host.example.com:9000` | only that port, with that scheme |

### Subdomains: `*.example.com`

Press **Start** once. WebScan searches, replaces the `*.` line with one line for each subdomain found (with its IP address and where the name came from), **then scans them**. A subdomain can point to a system run by another company, such as a hosting or mail provider. To check the list first, turn on **Pause to check the list before scanning** in **Settings**, delete what you are not authorized to scan, then press Start again. Nothing is scanned if nothing is found, or if the scope or exclusions change during the search. Because the list replaces the `*.` line, type it again to search again.

- Two sources are used: public certificate logs through crt.sh, and DNS lookups of common names (`COMMON_NAMES` in `webscan_subdomains.py`).
- **crt.sh is an outside service and is sent the domain.** Turn it off in **Settings**, or use `--no-cert-logs`. It is sometimes slow or unavailable, and the result says so.
- DNS lookups use this computer's usual DNS, so the domain's DNS servers may see them. Typing the line looks nothing up.
- **The search cannot find every subdomain.** It misses unusual names that have no certificate of their own, including names covered only by a wildcard certificate.
- Only names that resolve to an IPv4 address are listed. The domain itself is not: add it on its own line.
- If the domain answers for any name, guessed names with only that answer are left out.
- `*.example.com:8443` and `https://*.example.com` give each line found the same port or scheme. A `*` anywhere else in the host is refused, as is `*.` before a shared ending such as `co.uk`. That check covers only common endings, so check your domain.
- Exclusions are IP addresses. To leave out a name, delete its line.
- One search covers up to 10 domains and looks up to 3,000 certificate log names for each.
- On the command line the search runs and **the scan starts straight away**. The list is printed first. To check it before scanning, use the app with the pause setting on.

Without a scheme, a port on a line uses HTTPS for the usual TLS ports and HTTP otherwise. A line with a port from the built-in OT list is refused, because that port would be sent a web request. IPv4 only.

Names that share an address are each asked for and get their own rows. The address is scanned once: one worker handles all its names, and the extra port checks run once. A domain is resolved to its first IPv4 address, and exclusions apply to that address. Live banners and screenshots connect to the scanned address and send the name, without trusting a new lookup for that name. A pictured page can still load content from other hosts.

### Import Nmap or Nessus results

Use **Import Nmap / Nessus** under the scope box (or drop the file on the box), or `python webscan_cli.py --import scan.xml`. It takes Nmap XML (`-oX`) and `.nessus` files. Importing sends nothing: it adds ordinary scope lines for you to check. Exclusions, the OT port rule, the large-scan warning and resume apply to them as to typed lines.

| In the file | Added to the scope |
|---|---|
| open TCP ports that look like web services | one line each, such as `https://192.0.2.1:8443` |
| a host with open or checked ports, none of them web | nothing |
| a host with no port information, such as from `nmap -sn` | the address, so the web port list is tried |
| a web service on a built-in OT port, a host that is down, IPv6 | nothing; the summary counts them |

- A port counts as web if its service name says HTTP or WWW, or if it is 80, 443, 8080 or 8443 with no service name. Run Nmap with `-sV` for better results.
- HTTP or HTTPS comes from what the file reports, with the usual TLS ports as a fallback when Nmap only guessed from the port number. A wrong choice shows up under **Web ports without a result**.
- Only IP addresses are imported, not host names. Add names by hand for sites that share an address.
- The page takes files up to 100 MB and the command line up to 200 MB.
- Check exclusions yourself: the file may hold hosts you must not scan.

## Screenshots and grouping

Screenshots are off by default. In **Settings**, choose which statuses to picture: 200 (the default), 401, 403, 404, 500 or 503. A status is pictured only if it is also recorded. On the command line, `--screenshots --screenshot-codes 200,403` records those codes and pictures them.

- A 401 that asks for a browser sign-in box (Basic, Digest, NTLM or Negotiate) cannot be pictured, and the log says so. No credentials are sent.
- For a redirect (301, 302, 303, 307 or 308), the picture is of **where it leads**, not the redirect itself. It is taken only if:
  - the destination host is in your scope: a domain written there, an address inside an IP or CIDR line, or, **if the scope had `*.example.com`, `example.com` and anything under it**, listed or not. Other domains are not covered. WebScan remembers the wildcard from the `# *.example.com: ... subdomain(s) found.` heading the search writes, so keep that line. Deleting a subdomain from the list stops it being scanned, but a redirect to it can still be pictured: to prevent that, exclude its IP address or turn screenshots of redirects off;
  - its address is not excluded; and
  - its port is one the scan tries for that line, and is not an OT port.
  Otherwise the activity log says why it was skipped. While picturing it, the browser cannot reach other hosts: a further redirect elsewhere fails, and content from other hosts (fonts, scripts, images) is missing. It can still follow a further redirect to another port on the same host. No proxy is used for these pictures. **Capture now** is not offered for redirects.

Above the results table you can group results:

- **Similar title and server:** titles match if they differ only in capitals or in words that contain a number, such as serial numbers, and server headers match on the product name without its version.
- **Screenshot looks:** your browser shrinks each saved picture and compares them. Nothing leaves the computer. It is approximate: check a group before treating its pages as the same. Up to 1,500 pictures are compared at a time.

Click a group heading to close or open it. Groups are a view only and are not in exports.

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

For a 3xx result, the `redirect` column holds where the reply points. It shows under the URL in the table and as **Redirects to** in exports. WebScan does not follow it, so the destination is not checked and may be outside your scope. To record redirects, select 301, 302 or other 3xx codes. Comparisons do not compare destinations.

A row's `name` column holds the domain it was asked for. Comparisons match on address and name. Against a scan saved without names, they match on address, if no address has more than one name.

### Page categories

The `category` column is read from the one response the scan already has. It sends nothing more.

- **Device type** (printer, camera, server management, storage, router or network device) comes from the title, the `Server` header and the sign-in realm. Page text is not used.
- **Login page** means a password box in the first 64 KB, a title such as "Sign in", or a 401 with a sign-in realm. Sign-in forms drawn by scripts are missed. Record status 401 to see those results.

A category is a guess. A blank one means no rule matched. Scans saved earlier have none. The rules are in `webscan_categories.py`.

### Assessment report

Above the results, choose **Executive (C-suite)** or **Technical** and press **Assessment report**. It saves an HTML page you can print or save as PDF. It is made on this computer from the saved scan and the local database; nothing is sent.

- **Executive:** an overall level of concern (High, Elevated, Moderate or Low), the top issues in plain words with how many systems each affects, recommended next steps, and what the assessment did not cover. No CVE numbers.
- **Technical:** the same issues with addresses, software versions, the top CVEs for each (type of flaw, CVSS, EPSS, whether used in attacks), ATT&CK codes and mitigations for open services, a list of every web service found, banners WebScan could not check, and an appendix of every possible CVE.
- Reports open in dark mode. To change that, turn off **Settings > Assessment reports > Dark mode**. Printing or saving as PDF always gives a white page.
- Click **Prepared for** and **Prepared by** at the top of the page to type them before printing.
- Every finding is marked **not verified**. The level of concern comes from fixed rules: High for software with flaws used in attacks, reachable OT ports, or Telnet/FTP; Elevated for high or critical CVEs or open Remote Desktop, file sharing, VNC or remote management; Moderate for other CVEs, other remote logins or login pages.
- **PlexTrac findings (CSV)** in the same list saves the issues as PlexTrac's *Report Findings CSV* template (in PlexTrac: open a report, Findings, Add Findings, CSV). One finding per software version and per kind of open service, all with status Open and tags `webscan, unverified`. `cvss_temporal` holds the highest CVSS base score; `cwe` is blank; several CVEs and assets are separated by commas. The headers follow PlexTrac's documentation, which says the columns must match its template exactly: compare with the template your PlexTrac offers before the first import.
- The report covers addresses that answered. It does not list the scope or addresses that did not answer.

### CVEs on the Scan page

The **CVEs** column shows badges counting possible CVEs by severity, plus how many are on the known exploited list (those are also counted in their severity). In the side panel each piece of software is a closed group with the same badges; open it to see its CVEs, known exploited first. Each CVE has a short title made by WebScan, because NVD does not give one: the name of its weakness type (CWE), or the start of NVD's description when the type is missing or too broad. CVEs of the same type can share a title, so read the description. Click the cell for the panel; this opens saved information and does not contact the host. Clicking elsewhere on the row opens the host details, which fetches a live banner.

- **For this endpoint:** from this result's own `Server` header, or a greeting on the same port.
- **Other ports:** from service greetings elsewhere on the same address, such as SSH on port 22. These are not flaws in this web page.
- **Software or version not recognised**, **no version seen** and **none matched** do not mean safe.
- Sorting the column puts results with known exploited CVEs for that endpoint first. The search box also finds CVE IDs.
- The column is not in the scan page's exports. Use the **Findings** tab to export CVEs.

### Resume a stopped scan

Use **Resume** in History, or `python webscan_cli.py --resume FILE.csv`. It also works after WebScan was closed or crashed during a scan.

- It uses the scope, exclusions and settings the scan started with. To change them, start a new scan. The command line refuses other scan options with `--resume`.
- Finished addresses are skipped. An address that was being scanned is scanned again, and results go into the same file. Addresses finished shortly before a crash may be scanned again.
- Domains are looked up again. A name that now points to a new address is scanned there.
- The details are kept in `<scan>.state.json` next to the results and removed when the scan finishes. The list of ports without a result is not kept.
- Scans stopped by older copies of WebScan, made before resuming was added, cannot be resumed.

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
    python webscan_cli.py --resume scan_20260101_120000.csv
    python webscan_cli.py --import nmap.xml -e exclude.txt
    python webscan_cli.py "*.example.com" --no-cert-logs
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
| `webscan_categories.py` | page categories |
| `webscan_resume.py` | resuming a stopped scan |
| `webscan_import.py` | Nmap and Nessus import |
| `webscan_subdomains.py` | finding subdomains for `*.` lines |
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

Tests use only 127.0.0.1 (subdomain tests replace the DNS and crt.sh lookups). The HTTPS tests make a temporary certificate and are skipped unless the `cryptography` package is installed. GitHub Actions runs the tests on Windows and Linux.

## Demo

    python demo/webscan_demo.py

(or `release/WebScanDemo.exe` / `./release/WebScanDemo-linux`). Starts harmless test services on 127.0.0.1 and opens WebScan on port 18765 with a scan filled in. It works from any folder and does not touch the real app's scans or settings.

## Build the Windows .exe

On Windows, from this folder, with PyInstaller installed:

    python -m PyInstaller --onefile --windowed --name WebScan --icon webscan.ico --add-data "ui.html;." --add-data "vulndb.sqlite;." --paths . webscan_app.py

The result is unsigned. Managed computers may block it; get IT approval or have it signed. Do not work around the block.
