"""Local access control.

The web page holds no secret. A browser gets the access token only by trading in a launch
code: signed, tied to one port, short-lived and usable once. A key in the user's WebScan
folder lets a later launch (same user) make a fresh code for the copy already running,
after that copy proves it holds the same key.
"""
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import threading
import time

from webscan_config import DATA_DIR

INSTANCE_FILE = DATA_DIR / "instance.json"
OPEN_TTL = 60       # a link the app opens in the browser itself
PRINT_TTL = 600     # a link printed for a person to copy
CODE_RE = re.compile(r"(\d{1,12})\.([0-9a-f]{32})\.([0-9a-f]{64})")


def _mac(key, *parts):
    """HMAC-SHA256 of the parts, joined with |, under the key."""
    return hmac.new(key, "|".join(map(str, parts)).encode(), hashlib.sha256).hexdigest()


def make_code(key, port, ttl):
    """A one-time launch code for this port that expires after ttl seconds."""
    expires, nonce = int(time.time()) + ttl, secrets.token_hex(16)
    return f"{expires}.{nonce}.{_mac(key, 'launch', port, expires, nonce)}"


def launch_url(key, port, ttl):
    """The link that opens WebScan, with a launch code after the #."""
    # after "#", so the code is never sent in a request line
    return f"http://127.0.0.1:{port}/#launch={make_code(key, port, ttl)}"


def hello_proof(key, port, nonce):
    """Proof that this copy holds the key, so a new launch can trust the running copy."""
    return _mac(key, "hello", port, nonce)


class Access:
    """Secrets for one running server."""

    def __init__(self):
        """Make a fresh key and session token."""
        self.key = secrets.token_bytes(32)
        self.token = secrets.token_urlsafe(32)
        self._used = {}
        self._lock = threading.Lock()

    def redeem(self, code, port):
        """The access token for a good, unused, unexpired code; otherwise None."""
        m = CODE_RE.fullmatch(code) if isinstance(code, str) else None
        if not m:
            return None
        expires, nonce, mac = int(m.group(1)), m.group(2), m.group(3)
        now = time.time()
        if not hmac.compare_digest(mac, _mac(self.key, "launch", port, expires, nonce)):
            return None
        if not now <= expires <= now + PRINT_TTL + 1:
            return None
        with self._lock:
            self._used = {n: e for n, e in self._used.items() if e >= now}
            if nonce in self._used:
                return None
            self._used[nonce] = expires
        return self.token


def write_instance(port, key, path=INSTANCE_FILE):
    """Save port and key, readable by this user only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"port": port, "key": key.hex()}, f)
    os.replace(tmp, path)
    if os.name != "nt":           # on Windows the user profile's permissions already apply
        os.chmod(path.parent, 0o700)


def read_instance(path=INSTANCE_FILE):
    """The (port, key) of the running copy from its instance file, or None."""
    try:
        d = json.loads(path.read_text())
        return int(d["port"]), bytes.fromhex(d["key"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def remove_instance(key, path=INSTANCE_FILE):
    """Delete the instance file, but only if it belongs to this copy."""
    found = read_instance(path)
    if found and found[1] == key:     # never remove another copy's file
        try:
            path.unlink()
        except OSError:
            pass


def find_running(path=INSTANCE_FILE):
    """(port, key) of this user's running WebScan, or None. The server must prove it holds
    the key, so another program sitting on the port is not mistaken for WebScan."""
    found = read_instance(path)
    if not found:
        return None
    port, key = found
    nonce = secrets.token_hex(16)
    conn = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        conn.request("GET", f"/api/hello?nonce={nonce}")
        proof = json.loads(conn.getresponse().read(4096))["proof"]
        return found if hmac.compare_digest(str(proof), hello_proof(key, port, nonce)) else None
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
        return None
    finally:
        if conn:
            conn.close()
