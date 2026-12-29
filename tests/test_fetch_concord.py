from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import fetch_concord as fc  # noqa: E402

TAG = "v0.1.1+3"
ASSET = "concord-v0.1.1.3-x86_64-pc-windows-msvc.exe"
BINARY = b"fake-concord-binary"


def sums_text(entries: dict[str, str]) -> bytes:
    return "".join(f"{digest}  {name}\n" for name, digest in entries.items()).encode("utf-8")


class ReleaseTests(unittest.TestCase):
    def test_latest_tag_reads_redirected_tag(self) -> None:
        calls: list[str] = []

        def fetch(url: str, *, timeout: float, max_bytes: int, headers=None):
            calls.append(url)
            return b"<html></html>", "https://github.com/concord-net/concord/releases/tag/v0.1.1%2B3"

        self.assertEqual(fc.latest_tag(fetch=fetch), TAG)
        self.assertEqual(calls, [fc.LATEST_URL])

        def bad_fetch(url: str, *, timeout: float, max_bytes: int, headers=None):
            return b"<html></html>", "https://github.com/concord-net/concord/releases"

        with self.assertRaisesRegex(fc.FetchError, "did not redirect"):
            fc.latest_tag(fetch=bad_fetch)

        def evil_fetch(url: str, *, timeout: float, max_bytes: int, headers=None):
            return b"", "https://github.com/concord-net/concord/releases/tag/bad%20tag"

        with self.assertRaisesRegex(fc.FetchError, "unexpected release tag"):
            fc.latest_tag(fetch=evil_fetch)

    def test_target_and_asset_names(self) -> None:
        self.assertEqual(fc.target_for("Windows", "AMD64"), ("x86_64-pc-windows-msvc", ".exe"))
        self.assertEqual(fc.target_for("Linux", "x86_64"), ("x86_64-unknown-linux-gnu", ""))
        self.assertEqual(fc.target_for("Linux", "aarch64"), ("aarch64-unknown-linux-gnu", ""))
        self.assertEqual(fc.target_for("Darwin", "arm64"), ("aarch64-apple-darwin", ""))
        with self.assertRaises(fc.FetchError):
            fc.target_for("Plan9", "x86_64")
        with self.assertRaises(fc.FetchError):
            fc.target_for("Linux", "riscv64")

        self.assertEqual(fc.asset_name(TAG, "Windows", "AMD64"), ASSET)
        self.assertEqual(
            fc.asset_name(TAG, "Linux", "x86_64"),
            "concord-v0.1.1.3-x86_64-unknown-linux-gnu",
        )
        self.assertEqual(
            fc.asset_name("0.2.0", "Darwin", "arm64"),
            "concord-v0.2.0-aarch64-apple-darwin",
        )
        with self.assertRaises(fc.FetchError):
            fc.asset_name("bad tag", "Linux", "x86_64")

    def test_parse_sha256sums(self) -> None:
        digest = "a" * 64
        parsed = fc.parse_sha256sums(
            f"\n{digest.upper()}  {ASSET}\n{'b' * 64} *other.zip\n{digest}  {ASSET}\n"
        )
        self.assertEqual(parsed, {ASSET: digest, "other.zip": "b" * 64})
        self.assertEqual(fc.parse_sha256sums(f"{digest}  {ASSET}"), {ASSET: digest})

        for bad in ("", "not-a-line", f"xyz  {ASSET}", f"{digest}  {ASSET}\n{'c' * 64}  {ASSET}"):
            with self.subTest(bad=bad), self.assertRaises(fc.FetchError):
                fc.parse_sha256sums(bad)


class DownloadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.digest = hashlib.sha256(BINARY).hexdigest()
        self.asset_url = f"https://github.com/{fc.REPO}/releases/download/{TAG.replace('+', '%2B')}/{ASSET}"
        self.sums_url = f"https://github.com/{fc.REPO}/releases/download/{TAG.replace('+', '%2B')}/SHA256SUMS"

    def fake_fetch(self, responses: dict[str, object]):
        calls: list[str] = []

        def fetch(url: str, *, timeout: float, max_bytes: int, headers=None):
            calls.append(url)
            value = responses.get(url)
            if value is None:
                raise fc.FetchError(f"unexpected URL {url}")
            if isinstance(value, Exception):
                raise value
            assert isinstance(value, bytes)
            return value, url

        return fetch, calls

    def test_download_verifies_checksum_and_caches(self) -> None:
        responses = {self.sums_url: sums_text({ASSET: self.digest}), self.asset_url: BINARY}
        fetch, calls = self.fake_fetch(responses)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "concord"
            path = fc.download_concord(
                dest, tag=TAG, system="Windows", machine="AMD64", fetch=fetch
            )
            self.assertEqual(path, (dest / ASSET).resolve())
            self.assertEqual(path.read_bytes(), BINARY)
            marker = json.loads((dest / fc.MARKER_NAME).read_text(encoding="utf-8"))
            self.assertEqual(marker["tag"], TAG)
            self.assertEqual(marker["asset"], ASSET)
            self.assertEqual(marker["sha256"], self.digest)
            self.assertEqual(marker["size"], len(BINARY))
            self.assertEqual(calls, [self.sums_url, self.asset_url])

            def forbidden(url: str, **kwargs):
                raise AssertionError(f"cache hit should not fetch {url}")

            cached = fc.download_concord(
                dest, tag=TAG, system="Windows", machine="AMD64", fetch=forbidden
            )
            self.assertEqual(cached, path)

            (dest / ASSET).write_bytes(b"tampered")
            fetch, calls = self.fake_fetch(responses)
            redownloaded = fc.download_concord(
                dest, tag=TAG, system="Windows", machine="AMD64", fetch=fetch
            )
            self.assertEqual(redownloaded.read_bytes(), BINARY)
            self.assertEqual(calls, [self.sums_url, self.asset_url])

    def test_download_rejects_checksum_mismatch_and_missing_asset(self) -> None:
        wrong = sums_text({ASSET: "0" * 64})
        fetch, _ = self.fake_fetch({self.sums_url: wrong, self.asset_url: BINARY})
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            with self.assertRaisesRegex(fc.FetchError, "checksum mismatch"):
                fc.download_concord(dest, tag=TAG, system="Windows", machine="AMD64", fetch=fetch)
            self.assertFalse((dest / ASSET).exists())
            self.assertFalse((dest / fc.MARKER_NAME).exists())
            self.assertEqual(list(dest.glob("*.part")), [])

            missing = sums_text({"another-asset": self.digest})
            fetch, _ = self.fake_fetch({self.sums_url: missing})
            with self.assertRaisesRegex(fc.FetchError, "no entry"):
                fc.download_concord(dest, tag=TAG, system="Windows", machine="AMD64", fetch=fetch)

    def test_download_replaces_old_asset_after_upgrade(self) -> None:
        old_asset = "concord-v0.1.0-x86_64-pc-windows-msvc.exe"
        responses = {self.sums_url: sums_text({ASSET: self.digest}), self.asset_url: BINARY}
        fetch, calls = self.fake_fetch(responses)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp)
            (dest / old_asset).write_bytes(b"old")
            (dest / fc.MARKER_NAME).write_text(
                json.dumps({"tag": "v0.1.0", "asset": old_asset, "sha256": "0" * 64}),
                encoding="utf-8",
            )
            path = fc.download_concord(
                dest, tag=TAG, system="Windows", machine="AMD64", fetch=fetch
            )
            self.assertTrue(path.is_file())
            self.assertFalse((dest / old_asset).exists())
            self.assertEqual(calls, [self.sums_url, self.asset_url])

    @unittest.skipIf(os.name == "nt", "POSIX executable bit only")
    def test_linux_binary_is_executable(self) -> None:
        asset = "concord-v0.1.1.3-x86_64-unknown-linux-gnu"
        digest = hashlib.sha256(BINARY).hexdigest()
        asset_url = f"https://github.com/{fc.REPO}/releases/download/{TAG.replace('+', '%2B')}/{asset}"
        fetch, _ = self.fake_fetch({self.sums_url: sums_text({asset: digest}), asset_url: BINARY})
        with tempfile.TemporaryDirectory() as tmp:
            path = fc.download_concord(tmp, tag=TAG, system="Linux", machine="x86_64", fetch=fetch)
            self.assertTrue(os.access(path, os.X_OK))


if __name__ == "__main__":
    unittest.main()
