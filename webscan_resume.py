"""What is needed to carry on a stopped scan: its settings and the addresses already finished.

Saved next to the results as <scan>.state.json, and removed once the scan finishes.
"""
import bisect
import ipaddress
import json
import os
from pathlib import Path

STATE_VERSION = 1


def state_path(folder, scan_name):
    """The resume-state file that belongs to a scan."""
    return Path(folder) / f"{Path(scan_name).stem}.state.json"


def write_text(path, text):
    """Replace a file in one step, so an interrupted save cannot leave half a file."""
    path = Path(path)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8", newline="")
    os.replace(tmp, path)


class Finished:
    """Which (address, name) pairs are done. Most addresses have no name, so they are kept as
    ranges, which stays small even for very large scans."""

    def __init__(self, ranges=(), named=None):
        """Start from saved ranges and named sites, or empty."""
        self.ranges = [[int(a), int(b)] for a, b in ranges]       # sorted, not touching
        self.named = {ip: set(names) for ip, names in (named or {}).items()}

    def _index(self, n):
        """Position of the last range that starts at or before n, or -1."""
        return bisect.bisect_right(self.ranges, [n, float("inf")]) - 1

    def _has(self, n):
        """True if address number n is inside a finished range."""
        i = self._index(n)
        return i >= 0 and self.ranges[i][1] >= n

    def add(self, ip, names):
        """Mark an address (and the names on it) finished, joining it to neighbouring ranges."""
        n = int(ipaddress.IPv4Address(ip))
        done = self.names(ip) | set(names)
        if done != {""}:
            self.named[ip] = done
        if self._has(n):
            return
        i = self._index(n)
        left = i >= 0 and self.ranges[i][1] == n - 1
        right = i + 1 < len(self.ranges) and self.ranges[i + 1][0] == n + 1
        if left and right:
            self.ranges[i][1] = self.ranges.pop(i + 1)[1]
        elif left:
            self.ranges[i][1] = n
        elif right:
            self.ranges[i + 1][0] = n
        else:
            self.ranges.insert(i + 1, [n, n])

    def names(self, ip):
        """The names already done at this address; "" stands for the bare address."""
        if ip in self.named:
            return set(self.named[ip])
        return {""} if self._has(int(ipaddress.IPv4Address(ip))) else set()

    def remaining(self, ip, sites):
        """The sites on an address that are not finished yet."""
        done = self.names(ip)
        return tuple(site for site in sites if site[0] not in done)

    def to_json(self):
        """The finished list in a form that can be saved as JSON."""
        return {"ranges": [list(r) for r in self.ranges], "named": {ip: sorted(v) for ip, v in self.named.items()}}


def load(path):
    """(settings, Finished). Raises ValueError with a message that can be shown."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if data.get("version") != STATE_VERSION:
            raise ValueError("saved by a different version of WebScan")
        return dict(data["settings"]), Finished(data["finished"]["ranges"], data["finished"]["named"])
    except FileNotFoundError:
        raise ValueError("This scan has nothing to resume. It finished, or was saved without resume details.")
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as e:
        raise ValueError(f"Could not read the resume details: {e}")


class Lock:
    """Held while a scan is writing, so a second copy cannot resume it at the same time.
    The operating system lets go if the program ends, even after a crash."""

    def __init__(self, path):
        """Not locked yet; acquire() takes the lock."""
        self.path, self.file = Path(path), None

    def acquire(self):
        """Take the lock without waiting. Returns False if another copy holds it."""
        f = open(self.path, "a+b")
        try:
            if os.name == "nt":
                import msvcrt
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            f.close()
            return False
        self.file = f
        return True

    def release(self):
        """Let go of the lock and delete the lock file."""
        if not self.file:
            return
        self.file.close()
        self.file = None
        try:
            self.path.unlink()
        except OSError:
            pass
