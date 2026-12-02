#!/usr/bin/env python3
"""Run a WebScan scan from the terminal. Only scan systems you are authorized to test.

    python webscan_cli.py 192.0.2.10
    python webscan_cli.py -s scope.txt -e exclude.txt --all-ports --codes 200,401,403 -o results.csv

Scans are also saved to the normal scans folder, so they show up in History.
"""
import argparse
import shutil
import sys
import threading
import time
from pathlib import Path

import webscan_export
import webscan_import
import webscan_subdomains
import webscan_vulns
from webscan_config import CHECK_GROUPS, GROUP_IDS, MAX_PER_HOST, SCANS_DIR, SHOT_CODES
from webscan_job import ScanJob, parse_groups
from webscan_results import host_count
from webscan_targets import estimate, parse_web_ports

MAX_UNCONFIRMED = 65536
SCAN_SETTINGS = ("targets", "scope_file", "import_files", "exclude_file", "web_ports", "codes", "all_ports", "checks", "ports",
                 "no_cert_logs", "threads", "connect_timeout", "http_timeout", "per_host", "greetings", "screenshots", "screenshot_codes", "name")


def printable(text):
    """Text from scanned hosts must not be able to send control codes to the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def print_findings(result, top=10):
    """Print the possible findings, grouped by how an attacker could use them."""
    if not result["available"]:
        print("\nNo vulnerability database. Build one with: python tools/build_vulndb.py")
        return
    meta = result["db"]
    print(f"\nPossible findings, unverified (database built {meta['built']})")
    for v in result["versions"]:
        print(printable(f"  Seen: {v['product']} {v['version']} on {len(v['places'])} address(es), {v['confidence']} confidence: "
                        f"{v['cve_count']} possible CVEs, {v['kev_count']} on the known-exploited list"))
    tactics = {t["key"]: t["name"] for t in result["tactics"]}
    for access, label in result["access"].items():
        found = [i for i in result["items"] if i["access"] == access]
        if not found:
            continue
        print(f"\n  {label} ({len(found)})")
        for i in found[:top]:
            codes = " ".join(i["techniques"]) or "-"
            names = ", ".join(tactics[t] for t in i["tactics"]) or "no tactic"
            marks = ", ".join(webscan_export.flags_of(i))
            print(printable(f"    {i['name']}  {i['software']}  [{codes}; {names}]  {marks}"))
        if len(found) > top:
            print(f"    ... {len(found) - top} more (use --findings-out for all)")
    if result["unrecognised_count"]:
        print(f"  {result['unrecognised_count']} banner(s) had no recognised product and version")
    print("\n  A match is not proof of a vulnerability, and no match does not mean safe.")
    print("  For CVEs, the technique is WebScan's estimate from the CVSS score.")


def save_findings(result, path, name):
    """Write every finding as a table: .csv, .xlsx or .html, chosen by the file name."""
    items = webscan_export.select_findings(result)
    kind = Path(path).suffix.lower()
    if kind == ".xlsx":
        Path(path).write_bytes(webscan_export.findings_xlsx(result, items, name))
    elif kind == ".html":
        Path(path).write_text(webscan_export.findings_html(result, items, name), encoding="utf-8")
    else:
        Path(path).write_text(webscan_export.findings_csv(result, items), encoding="utf-8", newline="")


def build_parser():
    """The command-line options."""
    default_on = ",".join(g["id"] for g in CHECK_GROUPS if g["on"])
    p = argparse.ArgumentParser(prog="webscan_cli.py", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("targets", nargs="*", help="IP, CIDR, domain, *.domain, host:port or http(s) URL")
    p.add_argument("-s", "--scope-file", help="file with one target per line")
    p.add_argument("--import", action="append", default=[], metavar="FILE", dest="import_files",
                   help="add targets from an Nmap XML (-oX) or .nessus file; can be repeated")
    p.add_argument("-e", "--exclude-file", help="file of exclusions")
    p.add_argument("--no-cert-logs", action="store_true",
                   help="for *.domain, try common names only and do not send the domain to crt.sh")
    p.add_argument("--web-ports", default="", help='e.g. "80,443,8000/https" (default 80,443,8080,8443)')
    p.add_argument("--codes", default="200", help="HTTP status codes to record; 200 is always on")
    p.add_argument("--all-ports", action="store_true", help="one result per responding web port")
    p.add_argument("--checks", default=default_on,
                   help=f"extra port groups: {', '.join(GROUP_IDS)}, or none (default {default_on})")
    p.add_argument("--ports", action="append", default=[], metavar="GROUP=LIST",
                   help="replace a group's port list, e.g. custom=8008,5000-5005")
    p.add_argument("-p", "--threads", type=int, default=40, help="parallel hosts, 1-500 (default 40)")
    p.add_argument("-c", "--connect-timeout", type=int, default=1, help="seconds, 1-30 (default 1)")
    p.add_argument("-m", "--http-timeout", type=int, default=4, help="seconds, 1-60 (default 4)")
    p.add_argument("--per-host", type=int, default=1, help=f"port checks at once per host, 1-{MAX_PER_HOST}")
    p.add_argument("--greetings", action="store_true", help="listen for service greetings (never on OT ports)")
    p.add_argument("--screenshots", action="store_true", help="needs Chrome, Edge or Chromium")
    p.add_argument("--screenshot-codes", default="200", metavar="LIST",
                   help=f"status codes to picture, from {', '.join(map(str, SHOT_CODES))} (default 200); "
                        "they are also recorded")
    p.add_argument("--show-misses", action="store_true", help="list web ports that gave no result, and why")
    p.add_argument("--findings", action="store_true",
                   help="after the scan, list possible CVEs and ATT&CK codes from the local database")
    p.add_argument("--findings-out", metavar="FILE", help="save all findings as a table (.csv, .xlsx or .html)")
    p.add_argument("--name", default="", help="added to the saved file name")
    p.add_argument("-o", "--output", help="also copy the CSV to this path")
    p.add_argument("--resume", metavar="SCAN",
                   help="carry on a stopped scan, by its file name in the scans folder, with its saved settings")
    p.add_argument("--yes", action="store_true", help=f"confirm scans over {MAX_UNCONFIRMED} targets")
    return p


def make_job(args, parser):
    """Check the arguments and return a ScanJob. Exits with a message if they are wrong."""
    def read(path):
        """Read a text file, or stop with a clear error."""
        try:
            return Path(path).read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError) as e:
            parser.error(f"cannot read {path}: {e}")

    if args.findings_out and Path(args.findings_out).suffix.lower() not in (".csv", ".xlsx", ".html"):
        parser.error("--findings-out must end in .csv, .xlsx or .html")
    if args.resume:
        # a changed setting would be silently ignored, which for exclusions could do harm
        changed = [name for name in SCAN_SETTINGS if getattr(args, name) != parser.get_default(name)]
        if changed:
            parser.error("--resume uses the saved settings; remove: "
                         + ", ".join(n.replace("_", "-") for n in changed))
        try:
            return ScanJob.resume(args.resume)
        except (ValueError, OSError) as e:
            parser.error(str(e))
    imported = []
    for path in args.import_files:
        try:
            with open(path, "rb") as f:
                result = webscan_import.parse(f.read(webscan_import.MAX_BYTES + 1))
        except (OSError, ValueError) as e:
            parser.error(f"cannot import {path}: {e}")
        print(printable(f"Imported {Path(path).name}. {webscan_import.summary(result)}"))
        imported.append(webscan_import.scope_block(result, Path(path).name))
    scope = "\n".join(args.targets + ([read(args.scope_file)] if args.scope_file else []) + imported)
    exclude = read(args.exclude_file) if args.exclude_file else ""
    wanted = [] if args.checks.strip().lower() == "none" else [c.strip().lower() for c in args.checks.split(",") if c.strip()]
    lists = {}
    for item in args.ports:
        group, sep, ports = item.partition("=")
        if not sep or group not in GROUP_IDS:
            parser.error(f"--ports needs GROUP=LIST with GROUP one of {', '.join(GROUP_IDS)}")
        lists[group] = ports
    unknown = [c for c in wanted if c not in GROUP_IDS]
    if unknown:
        parser.error("unknown check group: " + ", ".join(unknown))
    unused = [g for g in lists if g not in wanted]
    if unused:
        parser.error("--ports was given for a group that is not in --checks: " + ", ".join(unused))
    groups, bad = parse_groups({g: {"on": g in wanted, "ports": lists.get(g, "")} for g in GROUP_IDS})
    web, bad_web = parse_web_ports(args.web_ports)
    if bad or bad_web:
        parser.error("invalid port(s): " + ", ".join(bad_web + bad))
    try:
        codes = sorted({200} | {int(c) for c in args.codes.split(",") if c.strip()})
    except ValueError:
        parser.error("--codes must be numbers separated by commas")
    if any(not 100 <= c <= 599 for c in codes):
        parser.error("--codes must be between 100 and 599")
    try:
        shot_codes = sorted({int(c) for c in args.screenshot_codes.split(",") if c.strip()})
    except ValueError:
        parser.error("--screenshot-codes must be numbers separated by commas")
    if not shot_codes or any(c not in SHOT_CODES for c in shot_codes):
        parser.error("--screenshot-codes must be from " + ", ".join(map(str, SHOT_CODES)))
    if args.screenshot_codes != parser.get_default("screenshot_codes"):
        if not args.screenshots:
            parser.error("--screenshot-codes needs --screenshots")
        codes = sorted(set(codes) | set(shot_codes))     # a code that is not recorded cannot be pictured
    limits = (("--threads", args.threads, 500), ("--connect-timeout", args.connect_timeout, 30),
              ("--http-timeout", args.http_timeout, 60), ("--per-host", args.per_host, MAX_PER_HOST))
    for name, value, high in limits:
        if not 1 <= value <= high:
            parser.error(f"{name} must be 1-{high}")
    info = estimate(scope, exclude)
    if info["wildcards"] and not (info["invalid"] or info["bad_exclusions"]):
        print("Searching for subdomains of " + ", ".join(info["wildcards"]) + "...", flush=True)
        expanded = webscan_subdomains.expand_scope(scope, not args.no_cert_logs)
        scope = expanded["scope"]
        for line in [line for line in scope.splitlines() if line.strip()] + expanded["notes"]:
            print(printable(line))
        info = estimate(scope, exclude)
        if info["wildcards"]:
            parser.error(f"only {webscan_subdomains.MAX_WILDCARDS} *. domains can be searched in one scan")
    if info["invalid"] or info["bad_exclusions"]:     # a mistyped exclusion must never be skipped
        parser.error("invalid scope or exclusion line(s): " + ", ".join(info["invalid"] + info["bad_exclusions"]))
    if not info["targets"]:
        parser.error("no targets: give an IP, CIDR or domain, or --scope-file")
    if info["targets"] > MAX_UNCONFIRMED and not args.yes:
        parser.error(f"{info['targets']:,} targets; add --yes if you really mean it")
    return ScanJob(scope, exclude, args.threads, args.connect_timeout, args.http_timeout, args.name,
                   codes, web, groups, args.screenshots, args.all_ports, args.per_host, args.greetings,
                   shot_codes)


def main(argv=None):
    """Run a scan from the command line, printing the log as it goes; Ctrl+C stops it cleanly."""
    parser = build_parser()
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    job = make_job(args, parser)
    SCANS_DIR.mkdir(parents=True, exist_ok=True)
    worker = threading.Thread(target=job.run, daemon=True)
    worker.start()
    shown = 0

    def show_logs():
        """Print the log lines that are new since the last call."""
        nonlocal shown
        lines = job.logs[shown:]
        shown += len(lines)
        for line in lines:
            print(printable(line), flush=True)

    while worker.is_alive():
        try:
            time.sleep(0.2)
            show_logs()
        except KeyboardInterrupt:
            if not job.stop.is_set():
                print("Stopping: finishing hosts that already have results...", flush=True)
                job.stop.set()
    show_logs()
    if args.show_misses and job.misses:
        print("\nWeb ports without a result:")
        for m in job.misses:
            who = f"  {m['name']}" if m.get("name") else ""
            print(printable(f"  {m['ip']}:{m['port']} ({m['scheme']}){who}  {m['reason']}"))
        if job.miss_total > len(job.misses):
            print(f"  ... {job.miss_total - len(job.misses)} more not listed")
    saved = SCANS_DIR / job.filename
    print(f"\n{host_count(job.rows)} web host(s), {len(job.rows)} web endpoint(s). Saved: {saved}")
    if job.state == "stopped":
        print(f"To carry on: python webscan_cli.py --resume {job.filename}")
    if args.findings or args.findings_out:
        result = webscan_vulns.analyze(job.rows)
        if args.findings:
            print_findings(result)
        if args.findings_out:
            if not result["available"]:
                print("No vulnerability database, so no findings file was written.", file=sys.stderr)
                return 1
            try:
                save_findings(result, args.findings_out, job.filename)
                print(f"Findings saved to {args.findings_out}")
            except OSError as e:
                print(f"Could not save findings to {args.findings_out}: {e}", file=sys.stderr)
                return 1
    if args.output:
        try:
            shutil.copyfile(saved, args.output)
            print(f"Copied to {args.output}")
        except OSError as e:
            print(f"Could not copy to {args.output}: {e}", file=sys.stderr)
            return 1
    return {"done": 0, "stopped": 130}.get(job.state, 1)


if __name__ == "__main__":
    sys.exit(main())
