"""Unit tests for mailstop.py (stdlib unittest only, no aiosmtpd required)."""

from __future__ import annotations

import asyncio
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import mailstop  # noqa: E402


def _envelope(mail_from: str = "sender@remote.example", rcpt_tos=None, content=b""):
    return SimpleNamespace(
        mail_from=mail_from,
        rcpt_tos=list(rcpt_tos) if rcpt_tos is not None else [],
        content=content,
    )


def _session(ip: str = "203.0.113.10"):
    return SimpleNamespace(peer=(ip, 54321))


class SanitizationTests(unittest.TestCase):
    def test_sanitize_log_field_strips_crlf_and_control_chars(self):
        raw = "evil@x.test\r\nFAKE | accept | from=boss\x00\x1b[31m"
        cleaned = mailstop.sanitize_log_field(raw)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\x1b", cleaned)
        self.assertEqual(cleaned.count("\n"), 0)

    def test_log_outputs_single_line_even_with_injected_fields(self):
        buf = io.StringIO()
        with mock.patch.object(sys, "stderr", buf):
            mailstop.log("reject-rcpt", "a@b\r\nINJECTED", "c@d\nLINE2", 12)
        lines = buf.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIn("from=a@b INJECTED", lines[0])
        self.assertIn("rcpt=c@d LINE2", lines[0])

    def test_sanitize_hostname_removes_maildir_unsafe_chars(self):
        self.assertEqual(mailstop.sanitize_hostname("mx01.example.org"), "mx01.example.org")
        self.assertEqual(mailstop.sanitize_hostname("bad:host/name\\here"), "bad_host_name_here")
        self.assertEqual(mailstop.sanitize_hostname("...hidden"), "hidden")
        self.assertEqual(mailstop.sanitize_hostname(""), "localhost")
        self.assertEqual(mailstop.sanitize_hostname("..."), "localhost")

    def test_sanitize_local_user_blocks_traversal_and_special_chars(self):
        for good in ("alice", "alice.smith", "bob_1", "tag+news", "user-2", "123"):
            self.assertEqual(mailstop.sanitize_local_user(good), good)
        for bad in (
            "",
            ".",
            "..",
            "../etc",
            "../../etc/passwd",
            ".hidden",
            ".greylist.json",
            "alice/bob",
            "alice\\bob",
            "a..b",
            "alice\r\nbob",
            "alice\x00bob",
            "alice bob",
            "-leadingdash",
            "a" * 65,
        ):
            self.assertIsNone(mailstop.sanitize_local_user(bad), f"expected reject for {bad!r}")

    def test_message_id_of_ignores_body_when_headers_use_lf_and_body_uses_crlf(self):
        # Regression: LF headers + CRLF blank line inside body must NOT treat body as headers.
        raw = (
            b"From: a@example.org\n"
            b"Subject: hello\n"
            b"\n"
            b"Message-ID: <spoofed-in-body@example.org>\r\n"
            b"\r\n"
            b"Actual body text."
        )
        self.assertEqual(mailstop.message_id_of(raw), "")

    def test_message_id_of_handles_folded_headers_and_sanitizes_control_chars(self):
        raw = (
            b"From: a@example.org\r\n"
            b"Message-ID:\r\n"
            b" \t<folded-id@example.org>\r\n"
            b"Message-ID: <second-ignored@example.org>\r\n"
            b"\r\n"
            b"body"
        )
        self.assertEqual(mailstop.message_id_of(raw), "<folded-id@example.org>")

        bare_cr = b"Message-ID: <abc\rdef>\n\nbody"
        mid = mailstop.message_id_of(bare_cr)
        self.assertNotIn("\r", mid)
        self.assertNotIn("\n", mid)

    def test_message_id_of_empty_headers_returns_empty(self):
        self.assertEqual(mailstop.message_id_of(b"\r\nMessage-ID: <body@x>\r\n"), "")
        self.assertEqual(mailstop.message_id_of(b"\nMessage-ID: <body@x>\n"), "")
        self.assertEqual(mailstop.message_id_of(b""), "")


class GreylistTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / ".greylist.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_greylist_first_reject_early_reject_then_pass_and_rotating_ip(self):
        now = 1_000_000.0
        with mock.patch("mailstop.time.time", side_effect=lambda: now):
            gl = mailstop.Greylist(self.path, pass_after=60, remember=3600)
            # First delivery: temporary reject
            self.assertFalse(gl.check("198.51.100.1", "alice@remote.org", "bob@example.org"))
            # Retry too soon (30s): still rejected
            now += 30
            self.assertFalse(gl.check("198.51.100.2", "alice@remote.org", "bob@example.org"))
            # Retry after pass_after from different IP: passes!
            now += 31
            self.assertTrue(gl.check("198.51.100.3", "<ALICE@remote.org>", "<BOB@example.org>"))
            # Persists across reload
            gl2 = mailstop.Greylist(self.path, pass_after=60, remember=3600)
            now += 10
            self.assertTrue(gl2.check("198.51.100.4", "alice@remote.org", "bob@example.org"))

    def test_greylist_expires_passed_and_unpassed_entries_on_check(self):
        now = 2_000_000.0
        with mock.patch("mailstop.time.time", side_effect=lambda: now):
            gl = mailstop.Greylist(self.path, pass_after=60, remember=1000)
            # Mature sender A
            self.assertFalse(gl.check("1.2.3.4", "a@x.test", "u@example.org"))
            now += 61
            self.assertTrue(gl.check("1.2.3.4", "a@x.test", "u@example.org"))
            # Start unpassed sender B
            self.assertFalse(gl.check("1.2.3.5", "b@x.test", "u@example.org"))

            # Advance past remember window without any intervening traffic
            now += 1001
            # Passed sender A must have expired -> temporary reject again!
            self.assertFalse(gl.check("1.2.3.4", "a@x.test", "u@example.org"))
            # Unpassed sender B must NOT instantly pass after expiring -> temporary reject!
            self.assertFalse(gl.check("1.2.3.5", "b@x.test", "u@example.org"))

    def test_greylist_recovers_from_corrupted_json_and_invalid_entries(self):
        for bad_payload in (
            "{not valid json",
            "[]",
            "null",
            '"a string"',
            "42",
        ):
            self.path.write_text(bad_payload, encoding="utf-8")
            gl = mailstop.Greylist(self.path)
            self.assertEqual(gl.data, {})
            self.assertFalse(gl.check("1.2.3.4", "a@x.test", "u@example.org"))

        # Mixed valid + corrupted entries
        self.path.write_text(
            json.dumps({
                "good@x|u@y": {"first": 1000.0, "passed": True, "last": 1005.0},
                "bad1@x|u@y": "not-a-dict",
                "bad2@x|u@y": {"passed": True},  # missing first
                "bad3@x|u@y": {"first": "nan", "passed": True},
                "bad4@x|u@y": {"first": True, "passed": True},
            }),
            encoding="utf-8",
        )
        gl = mailstop.Greylist(self.path)
        self.assertEqual(list(gl.data.keys()), ["good@x|u@y"])

    def test_greylist_enforces_max_entries_bound(self):
        now = 3_000_000.0
        with mock.patch("mailstop.time.time", side_effect=lambda: now):
            gl = mailstop.Greylist(self.path, pass_after=10, remember=3600, max_entries=3)
            # Make one passed entry
            gl.check("1.1.1.1", "vip@x.test", "u@example.org")
            now += 15
            self.assertTrue(gl.check("1.1.1.1", "vip@x.test", "u@example.org"))
            # Flood unpassed entries
            for i in range(10):
                now += 1
                gl.check("2.2.2.2", f"spam{i}@x.test", "u@example.org")
            self.assertLessEqual(len(gl.data), 3)
            # Passed VIP entry should be retained over unpassed spam
            self.assertIn("vip@x.test|u@example.org", gl.data)


class SeenMessageIdsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / ".seen_msgids.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_seen_before_ttl_expiry_and_persistence(self):
        now = 4_000_000.0
        with mock.patch("mailstop.time.time", side_effect=lambda: now):
            seen = mailstop.SeenMessageIds(self.path, remember=300)
            self.assertFalse(seen.seen_before("<ABC@example.org>"))
            self.assertTrue(seen.seen_before("  <abc@example.org>\r\n"))

            # Reload from disk
            seen2 = mailstop.SeenMessageIds(self.path, remember=300)
            now += 100
            self.assertTrue(seen2.seen_before("<abc@example.org>"))

            # Expire past window
            now += 201
            self.assertFalse(seen2.seen_before("<abc@example.org>"))
            # Immediately recorded again
            self.assertTrue(seen2.seen_before("<abc@example.org>"))

    def test_seen_disabled_when_remember_nonpositive(self):
        seen = mailstop.SeenMessageIds(self.path, remember=0)
        self.assertFalse(seen.seen_before("<id1@x>"))
        self.assertFalse(seen.seen_before("<id1@x>"))
        self.assertFalse(seen.has_seen("<id1@x>"))

    def test_seen_recovers_from_corrupted_json(self):
        self.path.write_text('["not", "a", "dict"]', encoding="utf-8")
        seen = mailstop.SeenMessageIds(self.path, remember=600)
        self.assertEqual(seen.data, {})
        self.assertFalse(seen.seen_before("<ok@x>"))

        self.path.write_text(
            json.dumps({"<ok@x>": 1234.5, "<bad1@x>": "oops", "<bad2@x>": True, "": 10.0}),
            encoding="utf-8",
        )
        seen2 = mailstop.SeenMessageIds(self.path, remember=600)
        self.assertEqual(list(seen2.data.keys()), ["<ok@x>"])

    def test_seen_enforces_max_entries_bound(self):
        now = 5_000_000.0
        with mock.patch("mailstop.time.time", side_effect=lambda: now):
            seen = mailstop.SeenMessageIds(self.path, remember=3600, max_entries=3)
            for i in range(6):
                now += 1
                self.assertFalse(seen.seen_before(f"<id-{i}@x>"))
            self.assertEqual(len(seen.data), 3)
            # Oldest entries evicted, newest retained
            self.assertFalse(seen.has_seen("<id-0@x>"))
            self.assertTrue(seen.has_seen("<id-5@x>"))


class MaildirAndHandlerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "mail"
        self.root.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_write_maildir_message_atomic_unique_and_safe_hostname(self):
        mbox = self.root / "alice"
        with mock.patch("mailstop.time.time", return_value=1700000000), \
             mock.patch("mailstop.time.monotonic_ns", return_value=42):
            p1 = mailstop.write_maildir_message(mbox, b"msg1", hostname="bad:host/name")
            p2 = mailstop.write_maildir_message(mbox, b"msg2", hostname="bad:host/name")

        self.assertNotEqual(p1, p2)
        self.assertEqual(p1.parent, mbox / "new")
        self.assertEqual(p2.parent, mbox / "new")
        self.assertEqual(p1.read_bytes(), b"msg1")
        self.assertEqual(p2.read_bytes(), b"msg2")
        self.assertNotIn(":", p1.name)
        self.assertNotIn("/", p1.name)
        self.assertEqual(list((mbox / "tmp").iterdir()), [])
        self.assertTrue((mbox / "cur").is_dir())

    def test_dir_size_bytes_ignores_symlinks_and_tolerates_vanishing_files(self):
        mbox = self.root / "alice" / "new"
        mbox.mkdir(parents=True)
        (mbox / "real.eml").write_bytes(b"a" * 1000)

        # Create a huge file OUTSIDE root and symlink to it from inside root
        outside = Path(self.tmp.name) / "outside_big.bin"
        outside.write_bytes(b"x" * 100_000)
        os.symlink(outside, mbox / "ext_link.eml")
        # Create a dangling symlink
        os.symlink(Path(self.tmp.name) / "missing_target", mbox / "broken_link.eml")

        self.assertEqual(mailstop.dir_size_bytes(self.root), 1000)

        # Simulate a file vanishing between scandir yield and stat()
        real_scandir = os.scandir

        class VanishingEntry:
            def __init__(self, real_entry, fail_stat: bool):
                self._e = real_entry
                self._fail = fail_stat
                self.path = real_entry.path

            def is_symlink(self):
                return self._e.is_symlink()

            def is_dir(self, follow_symlinks=True):
                return self._e.is_dir(follow_symlinks=follow_symlinks)

            def is_file(self, follow_symlinks=True):
                return self._e.is_file(follow_symlinks=follow_symlinks)

            def stat(self, follow_symlinks=True):
                if self._fail:
                    raise FileNotFoundError("moved to cur/")
                return self._e.stat(follow_symlinks=follow_symlinks)

        (mbox / "vanishing.eml").write_bytes(b"b" * 500)

        class WrappingScanDir:
            def __init__(self, path):
                self._cm = real_scandir(path)

            def __enter__(self):
                entries = list(self._cm.__enter__())
                return [
                    VanishingEntry(e, fail_stat=e.name == "vanishing.eml")
                    for e in entries
                ]

            def __exit__(self, *args):
                return self._cm.__exit__(*args)

        with mock.patch("mailstop.os.scandir", side_effect=WrappingScanDir):
            # Must NOT abort early; real.eml's 1000 bytes are still counted!
            self.assertEqual(mailstop.dir_size_bytes(self.root), 1000)

    def test_catch_all_blocks_path_traversal_and_symlink_mailbox(self):
        handler = mailstop.MailstopHandler(
            domain="example.org",
            users={"*"},
            root=self.root,
            max_bytes=1024 * 1024,
            max_disk_mb=10,
            greylist=None,
            dnsbl="",
        )
        sess = _session()
        for bad_rcpt in (
            "../../etc/cron@example.org",
            "../escape@example.org",
            ".@example.org",
            "..@example.org",
            ".hidden@example.org",
            "alice/bob@example.org",
            "alice\\bob@example.org",
            "@example.org",
            "alice\r\nbob@example.org",
            "alice@other.org",
            "a@b@example.org",
        ):
            env = _envelope()
            res = asyncio.run(handler.handle_RCPT(None, sess, env, bad_rcpt, []))
            self.assertTrue(res.startswith("550"), f"expected 550 for {bad_rcpt!r}, got {res!r}")
            self.assertEqual(env.rcpt_tos, [])

        # Valid catch-all recipient succeeds
        env = _envelope()
        res = asyncio.run(handler.handle_RCPT(None, sess, env, "<Alice.1+tag@EXAMPLE.ORG>", []))
        self.assertEqual(res, "250 OK")

        # Symlink mailbox directory is refused on delivery
        escape_dir = Path(self.tmp.name) / "escape"
        escape_dir.mkdir()
        os.symlink(escape_dir, self.root / "symlinked")
        env2 = _envelope(rcpt_tos=["symlinked@example.org"], content=b"Subject: hi\r\n\r\nhello")
        asyncio.run(handler.handle_DATA(None, sess, env2))
        self.assertEqual(list(escape_dir.iterdir()), [])

    def test_disk_cap_exact_boundary_oversized_and_multi_rcpt_without_poisoning_seen(self):
        # Set disk cap to 1024 bytes (1/1024 MB)
        seen = mailstop.SeenMessageIds(self.root / ".seen_msgids.json", remember=3600)
        handler = mailstop.MailstopHandler(
            domain="example.org",
            users={"alice", "bob"},
            root=self.root,
            max_bytes=10_000,
            max_disk_mb=1024 / (1024 * 1024),
            greylist=None,
            dnsbl="",
            seen=seen,
        )
        sess = _session()

        # 1. Single message larger than total disk cap on empty mailbox -> 452 in DATA, NOT recorded in seen
        big_msg = b"Message-ID: <big-1@x>\r\n\r\n" + (b"x" * 1100)
        env = _envelope(rcpt_tos=["alice@example.org"], content=big_msg)
        res = asyncio.run(handler.handle_DATA(None, sess, env))
        self.assertTrue(res.startswith("452"), f"expected 452, got {res}")
        self.assertFalse(seen.has_seen("<big-1@x>"))

        # 2. Multi-recipient total exceeds cap (600 * 2 = 1200 > 1024) -> 452, nothing written, not seen
        med_msg = b"Message-ID: <med-1@x>\r\n\r\n" + (b"y" * (600 - len(b"Message-ID: <med-1@x>\r\n\r\n")))
        self.assertEqual(len(med_msg), 600)
        env2 = _envelope(rcpt_tos=["alice@example.org", "bob@example.org"], content=med_msg)
        res2 = asyncio.run(handler.handle_DATA(None, sess, env2))
        self.assertTrue(res2.startswith("452"))
        self.assertFalse((self.root / "alice" / "new").exists())
        self.assertFalse(seen.has_seen("<med-1@x>"))

        # 3. Single recipient of 600 bytes fits -> 250 OK and recorded in seen
        env3 = _envelope(rcpt_tos=["alice@example.org"], content=med_msg)
        res3 = asyncio.run(handler.handle_DATA(None, sess, env3))
        self.assertTrue(res3.startswith("250"))
        self.assertTrue(seen.has_seen("<med-1@x>"))
        self.assertEqual(len(list((self.root / "alice" / "new").iterdir())), 1)

        # 4. Exact boundary: fill remaining space to exact 1024 bytes -> next RCPT must get 452 (off-by-one check)
        remaining = 1024 - mailstop.dir_size_bytes(self.root)
        self.assertGreater(remaining, 0)
        (self.root / "alice" / "new" / "pad.eml").write_bytes(b"z" * remaining)
        self.assertEqual(mailstop.dir_size_bytes(self.root), 1024)

        env4 = _envelope()
        rcpt_res = asyncio.run(handler.handle_RCPT(None, sess, env4, "alice@example.org", []))
        self.assertTrue(rcpt_res.startswith("452"), f"expected 452 at exact cap, got {rcpt_res}")

        # 5. Redelivery of already-seen Message-ID returns 250 (accept-dup) without writing
        dup_env = _envelope(rcpt_tos=["alice@example.org"], content=med_msg)
        dup_res = asyncio.run(handler.handle_DATA(None, sess, dup_env))
        self.assertTrue(dup_res.startswith("250"))
        self.assertEqual(len(list((self.root / "alice" / "new").iterdir())), 2)

    def test_max_bytes_rejects_with_552(self):
        handler = mailstop.MailstopHandler(
            domain="example.org",
            users={"alice"},
            root=self.root,
            max_bytes=100,
            max_disk_mb=10,
            greylist=None,
            dnsbl="",
        )
        env = _envelope(rcpt_tos=["alice@example.org"], content=b"a" * 101)
        res = asyncio.run(handler.handle_DATA(None, _session(), env))
        self.assertTrue(res.startswith("552"))


if __name__ == "__main__":
    unittest.main()
