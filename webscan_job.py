"""A running scan: worker threads, progress, logging and autosave."""
import ipaddress
import json
import re
import threading
import time
from pathlib import Path

import webscan_resume
import webscan_shots as shots_mod
from webscan_config import CHECK_GROUPS, MAX_PER_HOST, SCANS_DIR, WEB
from webscan_net import scan_host
from webscan_results import host_count, name_of, parse_scan_rows, rows_to_csv
from webscan_targets import iter_hosts, iter_targets, parse_exclusions, parse_ports, redirect_destination


MAX_MISSES = 5000
SAVE_EVERY = 15     # seconds between saves when only the finished list has grown


def default_groups():
    """The port groups that are on by default, with their ports."""
    return {g["id"]: list(g["ports"]) for g in CHECK_GROUPS if g["on"] and g["ports"]}


def parse_groups(spec):
    """Settings from the page: {id: {"on": bool, "ports": "text"}} -> ({id: [ports]}, bad_tokens).
    A group that is missing uses its default. A group that is off is never contacted."""
    spec = spec if isinstance(spec, dict) else {}
    out, bad = {}, []
    for g in CHECK_GROUPS:
        s = spec.get(g["id"])
        s = s if isinstance(s, dict) else {}
        if s.get("on", g["on"]) is not True:
            continue
        ports, wrong = parse_ports(str(s.get("ports") or ""), g["ports"])
        bad += wrong
        if ports:
            out[g["id"]] = ports
    return out, bad


class ScanJob:
    """One scan: its settings, progress, results and log. run() does the scanning."""
    def __init__(self, scope, exclude, threads, conn_to, http_to, name, codes=(200,), web=WEB,
                 groups=None, shots=False, all_ports=False, per_host=1, greetings=False, shot_codes=(200,)):
        """Keep the scan's settings. Nothing is scanned until run()."""
        self.all_ports = all_ports
        self.greetings = greetings
        self.misses, self.miss_total, self._quiet_misses = [], 0, 0
        self.per_host = max(1, min(MAX_PER_HOST, per_host))
        self.want_shots = shots
        self.shots = shots and bool(shots_mod.BROWSER)
        self.shot_codes = shots_mod.parse_shot_codes(shot_codes)
        self.codes = tuple(codes) or (200,)
        self.web = web
        self.groups = default_groups() if groups is None else groups
        self.scope, self.exclude = scope, exclude
        self.threads, self.conn_to, self.http_to = threads, conn_to, http_to
        stamp = time.strftime("%Y%m%d_%H%M%S")
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name or "").strip("_")
        self.filename = f"scan_{stamp}{'_' + safe if safe else ''}.csv"
        self.state = "preparing"
        self.total = 0
        self.checked = 0
        self.rows = []
        self.web_ips, self.ot_ips = set(), set()     # kept as we go, so status polls stay cheap
        self.logs = []
        self.started = time.time()
        self.finished = None
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.done = webscan_resume.Finished()
        self.held = {}              # resumed scans: earlier rows of addresses that were not finished
        self.done_count = 0         # grows as addresses finish, so run() knows there is news to save
        self.resumed = False
        self.skipped = 0            # addresses finished before this run
        self.errors = 0
        self.file_lock = None
        self.settings = {"scope": scope, "exclude": exclude, "threads": threads, "conn_timeout": conn_to,
                         "http_timeout": http_to, "name": name or "", "codes": list(self.codes),
                         "web": [list(w) for w in self.web], "groups": self.groups, "shots": bool(shots),
                         "all_ports": bool(all_ports), "per_host": self.per_host, "greetings": bool(greetings),
                         "shot_codes": list(self.shot_codes)}

    @classmethod
    def resume(cls, scan_name):
        """A job that carries on a saved scan, with the settings it was started with, into the
        same results file. Raises ValueError with a message that can be shown."""
        name = Path(scan_name).name
        results = SCANS_DIR / name
        if not results.is_file():
            raise ValueError("The results file for this scan was not found.")
        saved, done = webscan_resume.load(webscan_resume.state_path(SCANS_DIR, name))
        try:
            job = cls(str(saved["scope"]), str(saved["exclude"]), int(saved["threads"]), int(saved["conn_timeout"]),
                      int(saved["http_timeout"]), str(saved["name"]), tuple(int(c) for c in saved["codes"]),
                      [(int(p), str(s)) for p, s in saved["web"]],
                      {str(g): [int(p) for p in ports] for g, ports in saved["groups"].items()},
                      saved["shots"] is True, saved["all_ports"] is True, int(saved["per_host"]),
                      saved["greetings"] is True, saved.get("shot_codes", [200]))   # absent in older saves
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            raise ValueError(f"Could not read the resume details: {e}")
        job.filename, job.done, job.resumed = name, done, True
        job.file_lock = job._take_lock()       # before reading the rows, so nothing else is writing them
        for r in parse_scan_rows(results.read_text(encoding="utf-8", errors="replace")):
            if name_of(r) in done.names(r["ip"]):
                job._add([r])
            else:                               # saved by a stop part way through this address
                job.held.setdefault(r["ip"], []).append(r)
        return job

    def _take_lock(self):
        """Lock this scan's files so another copy of WebScan cannot write them at the same time."""
        SCANS_DIR.mkdir(parents=True, exist_ok=True)
        lock = webscan_resume.Lock(SCANS_DIR / f"{Path(self.filename).stem}.lock")
        if not lock.acquire():
            raise ValueError("This scan is already running in another copy of WebScan.")
        return lock

    def log(self, msg):
        """Add a timed line to the scan log."""
        with self.lock:
            self.logs.append(f"{time.strftime('%H:%M:%S')}  {msg}")

    def save(self):
        """Write the results and the resume state to disk."""
        with self.lock:               # one snapshot, so the finished list never runs ahead of the rows
            rows = self.rows + [r for held in self.held.values() for r in held]
            finished = self.done.to_json()
        webscan_resume.write_text(SCANS_DIR / self.filename, rows_to_csv(rows))
        webscan_resume.write_text(webscan_resume.state_path(SCANS_DIR, self.filename), json.dumps(
            {"version": webscan_resume.STATE_VERSION, "settings": self.settings, "finished": finished}))

    def _add(self, found):
        """Add result rows and update the host counts."""
        with self.lock:
            self.rows.extend(found)
            for r in found:
                self.web_ips.add(r["ip"])
                if str(r["ot_count"]) not in ("", "0"):     # text in rows read back from a file
                    self.ot_ips.add(r["ip"])

    def _miss(self, ip, port, scheme, reason, is_open, name=""):
        """Record why a port gave no result, keeping the list to a useful size."""
        # Ports that connected are the useful ones, so dead addresses in a big sweep
        # get a smaller share of the list and cannot crowd them out.
        with self.lock:
            self.miss_total += 1
            if len(self.misses) >= MAX_MISSES or (not is_open and self._quiet_misses >= MAX_MISSES // 4):
                return
            self._quiet_misses += not is_open
            self.misses.append({"ip": ip, "name": name, "port": port, "scheme": scheme, "reason": reason, "open": is_open})

    def _picture(self, row):
        """Screenshot one result. For a redirect, picture where it leads, but only if that is in scope."""
        scheme = row["url"].split(":", 1)[0]
        name = row.get("name", "")
        out = shots_mod.shot_path(shots_mod.shot_dir(self.filename), row["ip"], row["port"], scheme, name)
        label = f"screenshot {row['ip']}:{row['port']}" + (f" ({name})" if name else "")
        url, ip, extra, of = row["url"], row["ip"], {}, ""
        if 300 <= int(row["status"]) <= 399:     # picture where it leads, if that is in scope
            url = row.get("redirect", "")
            if not url:
                self.log(f"{label}: skipped, the redirect did not say where it leads")
                return
            ip, refused = redirect_destination(url, self.scope, parse_exclusions(self.exclude), self.web)
            if not ip:
                self.log(f"{label}: skipped, redirects to {url} and {refused}")
                return
            extra, of = {"only_host": True}, f" of {url}"
        ok = shots_mod.take_screenshot(url, out, ip=ip, **extra)
        why = "" if ok else shots_mod.explain(shots_mod.LAST_SHOT_ERROR.get(str(out), ""))
        self.log(label + ": " + (f"saved{of}" if ok else f"failed{of}" + (f", {why}" if why else "")))

    def _worker(self, targets, targets_lock):
        """Scan hosts from the shared list until it runs out or the scan is stopped."""
        while not self.stop.is_set():
            with targets_lock:
                ip, sites = next(targets, (None, None))
            if ip is None:
                return
            failed = False
            try:
                found = scan_host(ip, self.conn_to, self.http_to, self.stop, self.codes,
                                  self.web, self.groups, self.all_ports, self.per_host,
                                  self.greetings, self._miss, sites)
            except Exception as e:
                self.log(f"Error while scanning {ip}: {e}")
                found, failed = [], True
            self._add(found)
            with self.lock:
                # earlier part-finished rows are replaced by new ones, and kept if there are none
                fresh = {name_of(r) for r in found}
                old = [r for r in self.held.pop(ip, []) if name_of(r) not in fresh]
                if old and self.stop.is_set():
                    self.held[ip] = old
                    old = []
            self._add(old)
            with self.lock:
                if not (self.stop.is_set() and not found):
                    self.checked += 1
            for row in found:
                if self.shots and row["status"] in self.shot_codes and not self.stop.is_set():
                    self._picture(row)
                ot = f"  OT:{row['ot_ports']}" if row["ot_ports"] else ""
                dom = f" ({row['name']})" if row.get("name") else ""
                kind = f"  ({row['category']})" if row.get("category") else ""
                moved = f"  redirects to {row['redirect']}" if row.get("redirect") else ""
                self.log(f"found {row['ip']}{dom} -> {row['url']} [{row['status']}]{moved}{ot}{kind}")
            with self.lock:
                if failed:
                    self.errors += 1
                elif not self.stop.is_set():     # after a stop this address may be only part done
                    self.done.add(ip, [site[0] for site in sites])
                    self.done_count += 1

    def _unfinished(self, hosts):
        """Leave out the hosts (and names) an earlier run of this scan already finished."""
        for ip, sites in hosts:
            if self.resumed:
                with self.lock:              # workers add to the finished list while this reads it
                    sites = self.done.remaining(ip, sites)
            if sites:
                yield ip, sites

    def _log_settings(self):
        """Write the scan's settings at the top of the log."""
        self.log(f"Scanning {self.total} target(s) with {self.threads} threads"
                 + " (recording HTTP codes: " + ", ".join(map(str, self.codes)) + ")")
        self.log("Web ports: " + ", ".join(str(p) for p, _ in self.web))
        for g in CHECK_GROUPS:
            ports = self.groups.get(g["id"])
            self.log(f"{g['label']}: " + (" ".join(map(str, ports)) if ports else "off"))
        if self.greetings:
            self.log("Service greetings: on (listen only; never on OT ports)")
        if self.per_host > 1:
            self.log(f"Port checks at once per host: {self.per_host}")
        if self.shots:
            self.log("Screenshots: on (" + Path(shots_mod.BROWSER).name + ", HTTP "
                     + ", ".join(map(str, self.shot_codes)) + " results)")
            missing = [c for c in self.shot_codes if c not in self.codes]
            if missing:
                self.log("Not recorded, so not pictured: HTTP " + ", ".join(map(str, missing)))
        else:
            self.log("Screenshots: " + ("off (no Chrome/Edge found)" if self.want_shots else "off"))
        if self.all_ports:
            self.log("Show all web ports: on (one result per responding port)")

    def run(self):
        """Scan every target with a pool of threads, save as it goes, then take any screenshots."""
        try:
            excl = parse_exclusions(self.exclude)
            stats = {}
            self.total = sum(1 for _ in iter_targets(self.scope, excl, stats))
            for bad in stats.get("invalid", [])[:20]:
                self.log(f"Skipped invalid scope line: {bad}")
            for wild in stats.get("wildcards", []):
                self.log(f"Skipped {wild}: its subdomains have not been searched for")
            if stats.get("excluded"):
                self.log(f"Excluded {stats['excluded']} address(es)")
            self._log_settings()
            self.state = "running"
            if self.file_lock is None:
                self.file_lock = self._take_lock()
            targets = self._unfinished(iter_hosts(self.scope, excl))
            if self.resumed:
                # counted up front, so progress starts where the earlier run left off
                self.skipped = sum(1 for ip, sites in iter_hosts(self.scope, excl)
                                   if not self.done.remaining(ip, sites))
                self.checked = self.skipped
                self.log(f"Resuming: {self.skipped} address(es) were already finished")
            targets_lock = threading.Lock()
            pool = [threading.Thread(target=self._worker, args=(targets, targets_lock), daemon=True)
                    for _ in range(self.threads)]
            for t in pool:
                t.start()
            saved, saved_done, next_save, last_save = len(self.rows), 0, 0.0, time.monotonic()
            self.save()
            while any(t.is_alive() for t in pool):
                time.sleep(1)
                # rewrite the CSV only when it has changed, and less often once that gets slow
                news = len(self.rows) != saved or (self.done_count != saved_done
                                                   and time.monotonic() - last_save >= SAVE_EVERY)
                if news and time.monotonic() >= next_save:
                    saved, saved_done, last_save = len(self.rows), self.done_count, time.monotonic()
                    started = time.monotonic()
                    self.save()
                    next_save = time.monotonic() + 20 * (time.monotonic() - started)
                if self.stop.is_set():
                    self.state = "stopping"
            if not self.stop.is_set():
                with self.lock:               # addresses no longer in scope keep their earlier rows
                    leftover = [r for held in self.held.values() for r in held]
                    self.held = {}
                self._add(leftover)
            self.state = "stopped" if self.stop.is_set() else "done"
            self.log(("Stopped, partial results saved" if self.stop.is_set() else "Scan complete")
                     + f": {host_count(self.rows)} web host(s)")
        except Exception as e:  # pragma: no cover
            self.state = "error"
            self.log(f"Error: {e}")
        finally:
            self.finished = time.time()
            if self.file_lock:
                try:
                    self.save()
                    if self.state == "done" and not self.errors:      # nothing left to resume
                        webscan_resume.state_path(SCANS_DIR, self.filename).unlink(missing_ok=True)
                except Exception as e:
                    self.log(f"Could not save: {e}")
                self.file_lock.release()
                self.file_lock = None

    def status(self, row_since, log_since, miss_since=0):
        """Progress, plus the rows, log lines and misses that are new since the page last asked."""
        with self.lock:
            rows = self.rows[row_since:]
            logs = self.logs[log_since:]
            misses = self.misses[miss_since:]
            n_misses, miss_total = len(self.misses), self.miss_total
            n_rows, n_logs = len(self.rows), len(self.logs)
            n_hosts, ot_hosts = len(self.web_ips), len(self.ot_ips)
            checked = self.checked
        end = self.finished or time.time()
        return {"state": self.state, "skipped": self.skipped, "total": self.total, "checked": min(checked, self.total) if self.total else checked,
                "found": n_hosts, "ot_hosts": ot_hosts, "groups": list(self.groups),
                "elapsed": round(end - self.started, 1), "filename": self.filename, "shots": self.shots,
                "rows": rows, "row_next": n_rows, "logs": logs, "log_next": n_logs,
                "misses": misses, "miss_next": n_misses, "miss_total": miss_total}
