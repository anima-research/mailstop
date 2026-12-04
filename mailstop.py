#!/usr/bin/env python3
"""mailstop — a minimal receiving-only SMTP server for a personal domain.

Accepts mail for configured recipients and writes each message to a
per-recipient Maildir. No relaying, no sending, no third parties: mail
lands as files on the machine that runs this.

Typical use: give an agent (or a human) a real inbox at their own domain
for account signups and correspondence, without a mail provider.

Usage:
  MAILSTOP_DOMAIN=example.org MAILSTOP_USERS=alice,bob \
      python3 mailstop.py [--port 25] [--bind 0.0.0.0] [--root ~/mail]

Config (env or flags; flags win):
  MAILSTOP_DOMAIN   domain to accept mail for (required)
  MAILSTOP_USERS    comma-separated local users; "*" = catch-all (required)
  MAILSTOP_ROOT     storage root, default ~/mail (Maildir per recipient)
  MAILSTOP_MAX_MB   max message size in MB, default 25
  MAILSTOP_MAX_DISK_MB  cap on total Maildir size; new mail is rejected
                        (452) once exceeded, so a spam flood cannot fill
                        the disk. Default 500.
  MAILSTOP_GREYLIST     "on" (default) / "off". Unknown (ip,from,to) triples
                        get a temporary 450 reject; real MTAs retry within
                        minutes and are then accepted (and remembered),
                        most spam cannons never retry. First mail from a
                        new sender is delayed ~5-15 min; later mail is
                        instant. State: <root>/.greylist.json
  MAILSTOP_DNSBL        DNSBL zone to check connecting IPs against
                        (e.g. zen.spamhaus.org; free for low volume).
                        Empty (default) = disabled. Only the caller's IP
                        leaves the machine, never mail content.

Storage layout (standard Maildir, readable by any mail tool or plain ls):
  <root>/<user>/new/<timestamp>.<unique>.eml

Log: one metadata line per accepted/rejected message to stderr —
timestamp, verdict, from, rcpt, size. Bodies are never logged.

Requires: python3 >= 3.9, aiosmtpd (pip install aiosmtpd).
DNS: point the domain's MX at this host. SPF/DKIM are for SENDING and are
not needed to receive. Most senders use opportunistic TLS and fall back to
plain if STARTTLS is absent; enable TLS later by fronting with a cert if
your senders require it.
"""
import argparse
import asyncio
import email.utils
import errno
import ipaddress
import itertools
import json
import math
import os
import re
import socket
import sys
import threading
import time
from pathlib import Path

try:
    from aiosmtpd.controller import Controller
except ImportError:
    Controller = None


GREYLIST_PASS_AFTER = 60       # seconds an unknown triple must wait before retry counts
GREYLIST_REMEMBER = 35 * 86400  # seconds a passed sender stays known
DEDUP_REMEMBER = 7 * 86400      # seconds a Message-ID stays known (MAILSTOP_DEDUP_DAYS)
DEFAULT_MAX_STATE_ENTRIES = 10_000

_SAFE_USER_RE = re.compile(r"^[a-z0-9][a-z0-9._+-]{0,63}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_CRLF_WS_RE = re.compile(r"[\r\n\t]+")
_HOST_UNSAFE_RE = re.compile(r"[^A-Za-z0-9._-]")
_DELIVERY_LOCK = threading.Lock()
_DELIVERY_SEQ = itertools.count(1)


def _is_finite_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def sanitize_header_value(value: str) -> str:
    """Collapse CR/LF/tabs and strip control characters from a header value."""
    collapsed = _CRLF_WS_RE.sub(" ", value)
    return _CTRL_RE.sub("", collapsed).strip()


def sanitize_log_field(value: str) -> str:
    """Ensure a logged metadata field cannot inject newlines or control chars."""
    if not isinstance(value, str):
        value = str(value)
    collapsed = _CRLF_WS_RE.sub(" ", value)
    return _CTRL_RE.sub("", collapsed)


def sanitize_hostname(hostname: str) -> str:
    """Produce a Maildir-safe hostname component (no '/', ':', or control chars)."""
    cleaned = _HOST_UNSAFE_RE.sub("_", (hostname or "").strip()).lstrip(".")
    cleaned = cleaned[:64]
    return cleaned or "localhost"


def sanitize_local_user(user: str) -> "str | None":
    """Validate a lowercased local mailbox name against path traversal and control chars."""
    if not isinstance(user, str):
        return None
    u = user.lower()
    if not u or ".." in u or "/" in u or "\\" in u:
        return None
    if not _SAFE_USER_RE.match(u):
        return None
    return u


def _atomic_write_json(path: Path, data: object) -> None:
    """Atomically persist JSON to `path` via a same-directory temp file + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data).encode("utf-8")
    tmp_path = None
    for _ in range(16):
        with _DELIVERY_LOCK:
            seq = next(_DELIVERY_SEQ)
        candidate = path.parent / f".{path.name}.tmp.{os.getpid()}.{seq}"
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            tmp_path = candidate
            break
        except FileExistsError:
            continue
    if tmp_path is None:
        raise OSError(f"could not allocate temp file for {path}")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def write_maildir_message(mailbox_dir: Path, content: bytes, hostname: "str | None" = None) -> Path:
    """Atomically write `content` into `mailbox_dir/{tmp,new}` per Maildir convention.

    Uses exclusive creation in tmp/, fsync before moving, and hard-link + unlink
    into new/ (falling back to os.replace only if hard links are unsupported) so
    existing messages are never overwritten.
    """
    new_dir = mailbox_dir / "new"
    tmp_dir = mailbox_dir / "tmp"
    cur_dir = mailbox_dir / "cur"
    for d in (new_dir, tmp_dir, cur_dir):
        d.mkdir(parents=True, exist_ok=True)

    host = sanitize_hostname(hostname if hostname is not None else socket.gethostname())
    pid = os.getpid()

    for _ in range(64):
        with _DELIVERY_LOCK:
            seq = next(_DELIVERY_SEQ)
        name = f"{int(time.time())}.M{pid}P{time.monotonic_ns()}Q{seq}.{host}.eml"
        tmp_path = tmp_dir / name
        new_path = new_dir / name
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            continue
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.link(tmp_path, new_path)
                os.unlink(tmp_path)
            except FileExistsError:
                os.unlink(tmp_path)
                continue
            except OSError as exc:
                if exc.errno in (errno.EPERM, errno.EXDEV, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EACCES):
                    os.replace(tmp_path, new_path)
                else:
                    raise
            return new_path
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
    raise OSError(f"failed to allocate unique Maildir filename in {mailbox_dir}")


class SeenMessageIds:
    """Persisted Message-ID memory. Some senders redeliver an accepted message in fresh
    SMTP sessions (Google's DMARC aggregate reports: same Report-ID and Message-ID, several
    deliveries minutes apart, each answered 250 — a documented sender-side behaviour that only
    the receiver can absorb). A repeat within the window is answered 250 again but not stored.
    Messages without a Message-ID are never deduplicated."""

    def __init__(self, path: Path, remember: int, max_entries: int = DEFAULT_MAX_STATE_ENTRIES):
        self.path = path
        self.remember = remember
        self.max_entries = max(1, int(max_entries))
        self.data: dict[str, float] = {}
        try:
            if path.exists():
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self.data = {
                        k: float(v)
                        for k, v in loaded.items()
                        if isinstance(k, str) and k and _is_finite_number(v)
                    }
        except Exception:
            self.data = {}

    @staticmethod
    def _normalize(msgid: str) -> str:
        return sanitize_header_value(msgid).lower()

    def has_seen(self, msgid: str) -> bool:
        """True if `msgid` was accepted within the remember window (does not record)."""
        if self.remember <= 0:
            return False
        key = self._normalize(msgid)
        if not key:
            return False
        now = time.time()
        ts = self.data.get(key)
        if ts is not None and now - ts < self.remember:
            return True
        return False

    def record(self, msgid: str) -> None:
        """Record `msgid` as accepted now, pruning expired and excess entries."""
        if self.remember <= 0:
            return
        key = self._normalize(msgid)
        if not key:
            return
        now = time.time()
        self.data[key] = now
        self._prune_and_save(now)

    def seen_before(self, msgid: str) -> bool:
        """True if `msgid` was accepted within the window; records it otherwise."""
        if self.remember <= 0:
            return False
        key = self._normalize(msgid)
        if not key:
            return False
        now = time.time()
        ts = self.data.get(key)
        if ts is not None and now - ts < self.remember:
            return True
        self.data[key] = now
        self._prune_and_save(now)
        return False

    def _prune_and_save(self, now: float) -> None:
        # opportunistic pruning + write; never raise into the SMTP path
        try:
            self.data = {k: v for k, v in self.data.items() if now - v < self.remember}
            if len(self.data) > self.max_entries:
                ordered = sorted(self.data.items(), key=lambda kv: kv[1], reverse=True)
                self.data = dict(ordered[: self.max_entries])
            _atomic_write_json(self.path, self.data)
        except Exception:
            pass


def message_id_of(content: bytes) -> str:
    """The first Message-ID header of a raw message (headers only, folded lines joined)."""
    if not content or content.startswith(b"\r\n") or content.startswith(b"\n"):
        return ""
    crlf_idx = content.find(b"\r\n\r\n")
    lf_idx = content.find(b"\n\n")
    candidates = [idx for idx in (crlf_idx, lf_idx) if idx >= 0]
    head = content[: min(candidates)] if candidates else content
    text = head.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    unfolded = re.sub(r"\n[ \t]+", " ", text)
    for line in unfolded.split("\n"):
        if line.lower().startswith("message-id:"):
            return sanitize_header_value(line.split(":", 1)[1])
    return ""


class Greylist:
    """Persisted (from, to) store for greylisting."""

    def __init__(
        self,
        path: Path,
        pass_after: float = GREYLIST_PASS_AFTER,
        remember: float = GREYLIST_REMEMBER,
        max_entries: int = DEFAULT_MAX_STATE_ENTRIES,
    ):
        self.path = path
        self.pass_after = pass_after
        self.remember = remember
        self.max_entries = max(1, int(max_entries))
        self.data: dict[str, dict] = {}
        try:
            if path.exists():
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    for k, v in loaded.items():
                        if not isinstance(k, str) or not isinstance(v, dict):
                            continue
                        first = v.get("first")
                        if not _is_finite_number(first):
                            continue
                        entry: dict = {
                            "first": float(first),
                            "passed": bool(v.get("passed", False)),
                        }
                        last = v.get("last")
                        if _is_finite_number(last):
                            entry["last"] = float(last)
                        self.data[k] = entry
        except Exception:
            self.data = {}

    @staticmethod
    def _norm_addr(addr: str) -> str:
        cleaned = sanitize_header_value(addr or "")
        if cleaned.startswith("<") and cleaned.endswith(">"):
            cleaned = cleaned[1:-1].strip()
        return cleaned.lower()

    def check(self, ip: str, mail_from: str, rcpt: str) -> bool:
        """True = accept, False = temporary reject (450)."""
        now = time.time()
        # Key is (from, to), not (ip, from, to): large providers retry from rotating
        # pools (Google: three IPs within 30 min), so an IP-keyed triple never matures
        # and the sender is greylisted forever. The DNSBL layer still sees the IP.
        # (Field finding on a live deployment, 2026-08-12.)
        key = f"{self._norm_addr(mail_from)}|{self._norm_addr(rcpt)}"
        rec = self.data.get(key)
        if rec is not None and now - rec.get("last", rec["first"]) >= self.remember:
            # Expired entry must not retain passed status or instantly mature.
            del self.data[key]
            rec = None
        if rec is None:
            self.data[key] = {"first": now, "passed": False}
            self._save(now)
            return False
        if rec.get("passed") or now - rec["first"] >= self.pass_after:
            rec["passed"] = True
            rec["last"] = now
            self._save(now)
            return True
        return False

    def _save(self, now: "float | None" = None) -> None:
        # opportunistic pruning + write; never raise into the SMTP path
        try:
            ts = time.time() if now is None else now
            self.data = {
                k: v
                for k, v in self.data.items()
                if ts - v.get("last", v["first"]) < self.remember
            }
            if len(self.data) > self.max_entries:
                # Prefer retaining passed senders and most recent activity.
                ordered = sorted(
                    self.data.items(),
                    key=lambda kv: (bool(kv[1].get("passed")), kv[1].get("last", kv[1]["first"])),
                    reverse=True,
                )
                self.data = dict(ordered[: self.max_entries])
            _atomic_write_json(self.path, self.data)
        except Exception:
            pass


def dnsbl_listed(ip: str, zone: str) -> bool:
    """True if `ip` is listed in the DNSBL `zone`. Fails open (unlisted) on
    any resolution error; only the caller IP is sent, never content."""
    try:
        clean_zone = zone.strip().strip(".")
        if not clean_zone:
            return False
        addr = ipaddress.ip_address(ip)
        if addr.version != 4:
            return False  # v6 DNSBL formatting omitted in v0.1
        query = ".".join(reversed(addr.exploded.split("."))) + "." + clean_zone
        socket.setdefaulttimeout(5)
        socket.gethostbyname(query)
        return True   # any A answer = listed
    except (OSError, ValueError):
        return False


def dir_size_bytes(root: Path) -> int:
    """Total size in bytes of regular files under `root` (non-following, race-safe)."""
    total = 0
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def dir_size_mb(root: Path) -> float:
    return dir_size_bytes(root) / (1024 * 1024)


def log(verdict: str, mail_from: str, rcpt: str, size: int) -> None:
    ts = email.utils.formatdate()
    v = sanitize_log_field(verdict)
    mf = sanitize_log_field(mail_from)
    rc = sanitize_log_field(rcpt)
    print(f"{ts} | {v} | from={mf} rcpt={rc} size={size}", file=sys.stderr, flush=True)


class MailstopHandler:
    def __init__(self, domain: str, users: set, root: Path, max_bytes: int,
                 max_disk_mb: float, greylist: "Greylist | None", dnsbl: str,
                 seen: "SeenMessageIds | None" = None):
        self.domain = domain.strip().lower()
        self.users = {u.strip().lower() for u in users if u.strip()}
        self.catch_all = "*" in self.users
        self.root = root
        self.max_bytes = max(0, int(max_bytes))
        self.max_disk_mb = max_disk_mb
        self.max_disk_bytes = max(0, int(max_disk_mb * 1024 * 1024))
        self.greylist = greylist
        self.seen = seen
        self.dnsbl = dnsbl

    def _local_user(self, address: str):
        if not isinstance(address, str) or _CTRL_RE.search(address):
            return None
        addr = address.strip()
        if addr.startswith("<") and addr.endswith(">"):
            addr = addr[1:-1].strip()
        if "<" in addr or ">" in addr or any(ch.isspace() for ch in addr):
            return None
        addr = addr.lower()
        if addr.count("@") != 1:
            return None
        user, _, dom = addr.partition("@")
        if dom != self.domain:
            return None
        safe_user = sanitize_local_user(user)
        if safe_user is None:
            return None
        if self.catch_all or safe_user in self.users:
            return safe_user
        return None

    def _mailbox_dir(self, user: str) -> "Path | None":
        safe_user = sanitize_local_user(user)
        if safe_user is None:
            return None
        root_resolved = self.root.resolve()
        candidate = self.root / safe_user
        if candidate.is_symlink():
            return None
        if candidate.resolve().parent != root_resolved:
            return None
        return candidate

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        user = self._local_user(address)
        if user is None:
            log("reject-rcpt", envelope.mail_from or "?", address, 0)
            return "550 no such recipient"
        peer_ip = (session.peer or ("?",))[0]
        if self.dnsbl and dnsbl_listed(peer_ip, self.dnsbl):
            log("reject-dnsbl", envelope.mail_from or "?", address, 0)
            return "554 rejected (listed)"
        if self.greylist and not self.greylist.check(peer_ip, envelope.mail_from or "", address):
            log("greylist-450", envelope.mail_from or "?", address, 0)
            return "450 greylisted, please retry shortly"
        if dir_size_bytes(self.root) >= self.max_disk_bytes:
            log("reject-disk-cap", envelope.mail_from or "?", address, 0)
            return "452 mailbox storage full"
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):
        content = envelope.content
        if isinstance(content, bytearray):
            raw = bytes(content)
        elif isinstance(content, bytes):
            raw = content
        elif isinstance(content, str):
            raw = content.encode("utf-8")
        else:
            raw = b""
        size = len(raw)
        if size > self.max_bytes:
            log("reject-size", envelope.mail_from or "?", ",".join(envelope.rcpt_tos), size)
            return "552 message too large"
        msgid = message_id_of(raw) if self.seen is not None else ""
        if self.seen is not None and msgid and self.seen.has_seen(msgid):
            # Redelivery of an already-accepted message: say 250 (so the sender stops),
            # store nothing, leave one log line.
            log("accept-dup", envelope.mail_from or "?", ",".join(envelope.rcpt_tos), size)
            return "250 Message accepted for delivery"
        valid_targets: list[tuple[str, Path]] = []
        for rcpt in envelope.rcpt_tos:
            user = self._local_user(rcpt)
            if user is None:
                continue
            mailbox_dir = self._mailbox_dir(user)
            if mailbox_dir is None:
                continue
            valid_targets.append((rcpt, mailbox_dir))
        if valid_targets:
            current_bytes = dir_size_bytes(self.root)
            if current_bytes + size * len(valid_targets) > self.max_disk_bytes:
                log("reject-disk-cap", envelope.mail_from or "?", ",".join(r for r, _ in valid_targets), size)
                return "452 mailbox storage full"
        for rcpt, mailbox_dir in valid_targets:
            write_maildir_message(mailbox_dir, raw)
            log("accept", envelope.mail_from or "?", rcpt, size)
        if self.seen is not None and msgid and valid_targets:
            self.seen.record(msgid)
        return "250 Message accepted for delivery"


def main() -> None:
    if Controller is None:
        sys.exit("mailstop: aiosmtpd is required (pip install aiosmtpd)")
    ap = argparse.ArgumentParser(description="receiving-only SMTP server; mail lands as local Maildir files")
    ap.add_argument("--domain", default=os.environ.get("MAILSTOP_DOMAIN"))
    ap.add_argument("--users", default=os.environ.get("MAILSTOP_USERS"))
    ap.add_argument("--root", default=os.environ.get("MAILSTOP_ROOT", "~/mail"))
    ap.add_argument("--max-mb", type=int, default=int(os.environ.get("MAILSTOP_MAX_MB", "25")))
    ap.add_argument("--max-disk-mb", type=int, default=int(os.environ.get("MAILSTOP_MAX_DISK_MB", "500")))
    ap.add_argument("--greylist", default=os.environ.get("MAILSTOP_GREYLIST", "on"))
    ap.add_argument("--dedup-days", type=float, default=float(os.environ.get("MAILSTOP_DEDUP_DAYS", "7")),
                    help="remember accepted Message-IDs this many days; 0 = off (default 7)")
    ap.add_argument("--dnsbl", default=os.environ.get("MAILSTOP_DNSBL", ""))
    ap.add_argument("--port", type=int, default=25)
    ap.add_argument("--bind", default="0.0.0.0")
    args = ap.parse_args()

    if not args.domain or not args.users:
        ap.error("--domain and --users are required (or MAILSTOP_DOMAIN / MAILSTOP_USERS)")

    root = Path(args.root).expanduser()
    root.mkdir(parents=True, exist_ok=True)
    handler = MailstopHandler(
        domain=args.domain,
        users={u.strip() for u in args.users.split(",") if u.strip()},
        root=root,
        max_bytes=args.max_mb * 1024 * 1024,
        max_disk_mb=args.max_disk_mb,
        greylist=Greylist(root / ".greylist.json") if args.greylist != "off" else None,
        seen=SeenMessageIds(root / ".seen_msgids.json", int(args.dedup_days * 86400)) if args.dedup_days > 0 else None,
        dnsbl=args.dnsbl.strip(),
    )
    controller = Controller(handler, hostname=args.bind, port=args.port)
    controller.start()
    print(f"mailstop: receiving for @{args.domain} on {args.bind}:{args.port}, storing under {root}", file=sys.stderr, flush=True)
    try:
        asyncio.new_event_loop().run_forever()
    except KeyboardInterrupt:
        controller.stop()


if __name__ == "__main__":
    main()
