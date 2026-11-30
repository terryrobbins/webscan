"""A running scan: worker threads, progress, logging and autosave."""
import re
import threading
import time
from pathlib import Path

import webscan_shots as shots_mod
from webscan_config import CHECK_GROUPS, MAX_PER_HOST, SCANS_DIR, WEB
from webscan_net import scan_host
from webscan_results import host_count, rows_to_csv
from webscan_targets import HOSTNAMES, iter_targets, parse_exclusions, parse_ports


MAX_MISSES = 5000


def default_groups():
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
    def __init__(self, scope, exclude, threads, conn_to, http_to, name, codes=(200,), web=WEB,
                 groups=None, shots=False, all_ports=False, per_host=1, greetings=False):
        self.all_ports = all_ports
        self.greetings = greetings
        self.misses, self.miss_total, self._quiet_misses = [], 0, 0
        self.per_host = max(1, min(MAX_PER_HOST, per_host))
        self.want_shots = shots
        self.shots = shots and bool(shots_mod.BROWSER)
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

    def log(self, msg):
        with self.lock:
            self.logs.append(f"{time.strftime('%H:%M:%S')}  {msg}")

    def save(self):
        with self.lock:
            rows = list(self.rows)
        (SCANS_DIR / self.filename).write_text(rows_to_csv(rows), encoding="utf-8", newline="")

    def _add(self, found):
        with self.lock:
            self.rows.extend(found)
            for r in found:
                self.web_ips.add(r["ip"])
                if r["ot_count"]:
                    self.ot_ips.add(r["ip"])

    def _miss(self, ip, port, scheme, reason, is_open):
        # Ports that connected are the useful ones, so dead addresses in a big sweep
        # get a smaller share of the list and cannot crowd them out.
        with self.lock:
            self.miss_total += 1
            if len(self.misses) >= MAX_MISSES or (not is_open and self._quiet_misses >= MAX_MISSES // 4):
                return
            self._quiet_misses += not is_open
            self.misses.append({"ip": ip, "port": port, "scheme": scheme, "reason": reason, "open": is_open})

    def _worker(self, targets, targets_lock):
        while not self.stop.is_set():
            with targets_lock:
                ip = next(targets, None)
            if ip is None:
                return
            try:
                found = scan_host(ip, self.conn_to, self.http_to, self.stop, self.codes,
                                  self.web, self.groups, self.all_ports, self.per_host,
                                  self.greetings, self._miss)
            except Exception as e:
                self.log(f"Error while scanning {ip}: {e}")
                found = []
            self._add(found)
            with self.lock:
                if not (self.stop.is_set() and not found):
                    self.checked += 1
            for row in found:
                if row["status"] == 200 and self.shots and not self.stop.is_set():
                    scheme = row["url"].split(":", 1)[0]
                    url = row["url"].replace(row["ip"], HOSTNAMES.get(row["ip"], row["ip"]), 1)
                    ok = shots_mod.take_screenshot(url, shots_mod.shot_path(
                        shots_mod.shot_dir(self.filename), row["ip"], row["port"], scheme))
                    self.log(f"screenshot {row['ip']}:{row['port']}: " + ("saved" if ok else "failed"))
                ot = f"  OT:{row['ot_ports']}" if row["ot_ports"] else ""
                dom = f" ({HOSTNAMES[row['ip']]})" if row["ip"] in HOSTNAMES else ""
                self.log(f"found {row['ip']}{dom} → {row['url']} [{row['status']}]{ot}")

    def _log_settings(self):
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
            self.log("Screenshots: on (" + Path(shots_mod.BROWSER).name + ", HTTP 200 results only)")
        else:
            self.log("Screenshots: " + ("off — no Chrome/Edge found" if self.want_shots else "off"))
        if self.all_ports:
            self.log("Show all web ports: on (one result per responding port)")

    def run(self):
        try:
            excl = parse_exclusions(self.exclude)
            stats = {}
            self.total = sum(1 for _ in iter_targets(self.scope, excl, stats))
            for bad in stats.get("invalid", [])[:20]:
                self.log(f"Skipped invalid scope line: {bad}")
            if stats.get("excluded"):
                self.log(f"Excluded {stats['excluded']} address(es)")
            self._log_settings()
            self.state = "running"
            targets = iter_targets(self.scope, excl)
            targets_lock = threading.Lock()
            pool = [threading.Thread(target=self._worker, args=(targets, targets_lock), daemon=True)
                    for _ in range(self.threads)]
            for t in pool:
                t.start()
            saved, next_save = 0, 0.0
            self.save()
            while any(t.is_alive() for t in pool):
                time.sleep(1)
                # rewrite the CSV only when it has changed, and less often once that gets slow
                if len(self.rows) != saved and time.monotonic() >= next_save:
                    saved = len(self.rows)
                    started = time.monotonic()
                    self.save()
                    next_save = time.monotonic() + 20 * (time.monotonic() - started)
                if self.stop.is_set():
                    self.state = "stopping"
            self.state = "stopped" if self.stop.is_set() else "done"
            self.log(("Stopped — partial results saved" if self.stop.is_set() else "Scan complete")
                     + f": {host_count(self.rows)} web host(s)")
        except Exception as e:  # pragma: no cover
            self.state = "error"
            self.log(f"Error: {e}")
        finally:
            self.finished = time.time()
            try:
                self.save()
            except Exception:
                pass

    def status(self, row_since, log_since, miss_since=0):
        with self.lock:
            rows = self.rows[row_since:]
            logs = self.logs[log_since:]
            misses = self.misses[miss_since:]
            n_misses, miss_total = len(self.misses), self.miss_total
            n_rows, n_logs = len(self.rows), len(self.logs)
            n_hosts, ot_hosts = len(self.web_ips), len(self.ot_ips)
            checked = self.checked
        end = self.finished or time.time()
        return {"state": self.state, "total": self.total, "checked": min(checked, self.total) if self.total else checked,
                "found": n_hosts, "ot_hosts": ot_hosts, "groups": list(self.groups),
                "elapsed": round(end - self.started, 1), "filename": self.filename, "shots": self.shots,
                "rows": rows, "row_next": n_rows, "logs": logs, "log_next": n_logs,
                "misses": misses, "miss_next": n_misses, "miss_total": miss_total}
