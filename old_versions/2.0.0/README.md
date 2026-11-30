# WebScan

A browser-based tool for finding web hosts during authorized network assessments. It runs a small server on 127.0.0.1 only and needs nothing but the Python standard library (3.10 or newer is what the automated tests target).

**Only scan networks and hosts you own or have written permission to test.**

## Run

Keep all the `.py` files and `ui.html` in one folder.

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

## Command line

    python webscan_cli.py 192.0.2.10
    python webscan_cli.py -s scope.txt -e exclude.txt --all-ports --codes 200,401,403 -o results.csv
    python webscan_cli.py 192.0.2.10 --checks common,remote --greetings --show-misses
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
| `ui.html` | the interface |

To add a port group, add an entry to `CHECK_GROUPS` in `webscan_config.py`.

## Test

    python -m unittest discover -s tests

Tests use only 127.0.0.1. The HTTPS tests make a temporary certificate and are skipped unless the `cryptography` package is installed. GitHub Actions runs the tests on Windows and Linux.

## Build the Windows .exe

On Windows, from this folder, with PyInstaller installed:

    python -m PyInstaller --onefile --windowed --name WebScan --icon webscan.ico --add-data "ui.html;." --paths . webscan_app.py

The result is unsigned. Managed computers may block it; get IT approval or have it signed. Do not work around the block.
