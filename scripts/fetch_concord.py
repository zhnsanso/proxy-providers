#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import platform
import re
import sys
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, unquote, urlsplit

from common import atomic_write_json, download_bounded

REPO = "concord-net/concord"
LATEST_URL = f"https://github.com/{REPO}/releases/latest"
MAX_RELEASE_PAGE_BYTES = 2 * 1024 * 1024
MAX_CHECKSUM_BYTES = 256 * 1024
MAX_BINARY_BYTES = 128 * 1024 * 1024
MARKER_NAME = ".concord-release.json"

_TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*\Z", re.ASCII)
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)

FetchFunc = Callable[..., tuple[bytes, str]]


class FetchError(RuntimeError):
    pass


def latest_tag(*, timeout: float = 30.0, fetch: FetchFunc = download_bounded) -> str:
    _, final_url = fetch(
        LATEST_URL,
        timeout=timeout,
        max_bytes=MAX_RELEASE_PAGE_BYTES,
        headers={"Accept": "text/html"},
    )
    path = urlsplit(final_url).path
    marker = "/releases/tag/"
    if marker not in path:
        raise FetchError(f"GitHub did not redirect to a release tag: {final_url}")
    tag = unquote(path.split(marker, 1)[1]).strip("/")
    if not _TAG_RE.fullmatch(tag):
        raise FetchError(f"unexpected release tag {tag!r}")
    return tag


def target_for(system: str, machine: str) -> tuple[str, str]:
    system_key = system.strip().lower()
    machine_key = machine.strip().lower()
    arch = {
        "x86_64": "x86_64",
        "amd64": "x86_64",
        "aarch64": "aarch64",
        "arm64": "aarch64",
    }.get(machine_key)
    if arch is None:
        raise FetchError(f"unsupported CPU architecture {machine!r}")
    if system_key in {"windows", "win32"}:
        return f"{arch}-pc-windows-msvc", ".exe"
    if system_key == "linux":
        return f"{arch}-unknown-linux-gnu", ""
    if system_key == "darwin":
        return f"{arch}-apple-darwin", ""
    raise FetchError(f"unsupported operating system {system!r}")


def asset_name(tag: str, system: str, machine: str) -> str:
    if not _TAG_RE.fullmatch(tag):
        raise FetchError(f"unexpected release tag {tag!r}")
    version = tag[1:] if tag[:1] in {"v", "V"} else tag
    version = version.replace("+", ".")
    target, suffix = target_for(system, machine)
    return f"concord-v{version}-{target}{suffix}"


def parse_sha256sums(text: str) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise FetchError(f"malformed SHA256SUMS line {line_no}")
        digest, name = parts
        name = name.strip()
        if name.startswith("*"):
            name = name[1:]
        if not _SHA256_RE.fullmatch(digest.lower()) or not name:
            raise FetchError(f"malformed SHA256SUMS line {line_no}")
        digest = digest.lower()
        if name in sums and sums[name] != digest:
            raise FetchError(f"conflicting SHA256SUMS entries for {name}")
        sums[name] = digest
    if not sums:
        raise FetchError("SHA256SUMS is empty")
    return sums


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _read_marker(path: Path) -> dict[str, Any] | None:
    try:
        marker = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return marker if isinstance(marker, dict) else None


def download_concord(
    dest_dir: Path | str,
    *,
    tag: str | None = None,
    timeout: float = 60.0,
    system: str | None = None,
    machine: str | None = None,
    fetch: FetchFunc = download_bounded,
) -> Path:
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)

    resolved_tag = tag or latest_tag(timeout=min(timeout, 30.0), fetch=fetch)
    asset = asset_name(
        resolved_tag,
        system or platform.system(),
        machine or platform.machine(),
    )
    binary_path = dest / asset
    marker_path = dest / MARKER_NAME
    marker = _read_marker(marker_path)

    if (
        isinstance(marker, dict)
        and marker.get("tag") == resolved_tag
        and marker.get("asset") == asset
        and isinstance(marker.get("sha256"), str)
        and _SHA256_RE.fullmatch(marker["sha256"])
        and binary_path.is_file()
        and hmac.compare_digest(_sha256_file(binary_path), marker["sha256"])
    ):
        if os.name != "nt" and not os.access(binary_path, os.X_OK):
            binary_path.chmod(binary_path.stat().st_mode | 0o111)
        print(f"Concord {resolved_tag} already verified: {binary_path}", file=sys.stderr)
        return binary_path.resolve()

    quoted_tag = quote(resolved_tag, safe="")
    sums_url = f"https://github.com/{REPO}/releases/download/{quoted_tag}/SHA256SUMS"
    sums_bytes, _ = fetch(
        sums_url,
        timeout=min(timeout, 30.0),
        max_bytes=MAX_CHECKSUM_BYTES,
        headers={"Accept": "text/plain"},
    )
    try:
        sums = parse_sha256sums(sums_bytes.decode("utf-8-sig"))
    except UnicodeDecodeError as exc:
        raise FetchError("SHA256SUMS is not valid UTF-8") from exc
    expected = sums.get(asset)
    if expected is None:
        raise FetchError(f"SHA256SUMS has no entry for {asset}")

    asset_url = f"https://github.com/{REPO}/releases/download/{quoted_tag}/{quote(asset)}"
    print(f"Downloading Concord {resolved_tag} ({asset})", file=sys.stderr)
    data, _ = fetch(asset_url, timeout=timeout, max_bytes=MAX_BINARY_BYTES)
    actual = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise FetchError(f"checksum mismatch for {asset}: expected {expected}, got {actual}")

    temp_path = dest / f".{asset}.part"
    try:
        temp_path.write_bytes(data)
        if os.name != "nt":
            temp_path.chmod(0o755)
        os.replace(temp_path, binary_path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise
    if os.name != "nt":
        binary_path.chmod(0o755)

    atomic_write_json(
        marker_path,
        {
            "tag": resolved_tag,
            "asset": asset,
            "sha256": expected,
            "size": len(data),
            "url": asset_url,
        },
    )
    old_asset = marker.get("asset") if isinstance(marker, dict) else None
    if isinstance(old_asset, str) and old_asset != asset and Path(old_asset).name == old_asset:
        (dest / old_asset).unlink(missing_ok=True)
    return binary_path.resolve()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Download and verify the latest Concord release for this platform."
    )
    parser.add_argument("--dest-dir", default=".work/concord")
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        binary = download_concord(args.dest_dir, timeout=args.timeout)
    except (FetchError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(binary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
