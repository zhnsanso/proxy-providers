#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import binascii
import csv
import hashlib
import io
import ipaddress
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from common import atomic_write_json, atomic_write_text, download_bounded, dump_provider_yaml

OFFICIAL_API_URL = "https://www.vpngate.net/api/iphone/"

MAX_SNAPSHOT_BYTES = 12 * 1024 * 1024
MAX_CONFIG_BYTES = 128 * 1024
MAX_CONFIG_LINE_BYTES = 1024
MAX_ROWS = 5000
DEFAULT_MAX_CANDIDATES = 30
MAX_CANDIDATES_LIMIT = 100

REQUIRED_COLUMNS = {
    "HostName",
    "IP",
    "Score",
    "Ping",
    "Speed",
    "CountryLong",
    "CountryShort",
    "NumVpnSessions",
    "OpenVPN_ConfigData_Base64",
}

OPENVPN_CIPHERS = {
    "AES-128-GCM",
    "AES-192-GCM",
    "AES-256-GCM",
    "AES-128-CBC",
    "AES-192-CBC",
    "AES-256-CBC",
    "CHACHA20-POLY1305",
}
OPENVPN_AUTHS = {"MD5", "SHA1", "SHA256", "SHA384", "SHA512"}
INLINE_BLOCKS = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"}
STATIC_BLOCKS = ("tls-auth", "tls-crypt", "tls-crypt-v2")
IGNORED_DIRECTIVES = {
    "allow-compression",
    "auth-nocache",
    "auth-user-pass",
    "client",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "explicit-exit-notify",
    "keepalive",
    "mute",
    "nobind",
    "persist-key",
    "persist-tun",
    "ping-timer-rem",
    "pull",
    "remote-cert-tls",
    "remote-random",
    "reneg-sec",
    "resolv-retry",
    "route-delay",
    "route-nopull",
    "tls-cipher",
    "tls-ciphersuites",
    "tls-client",
    "tls-exit",
    "tls-version-max",
    "tls-version-min",
    "topology",
    "verb",
    "verify-x509-name",
}
PROTOCOLS = {
    "udp": "udp",
    "udp4": "udp",
    "udp6": "udp",
    "tcp": "tcp",
    "tcp4": "tcp",
    "tcp6": "tcp",
    "tcp-client": "tcp",
    "tcp4-client": "tcp",
    "tcp6-client": "tcp",
}

FetchFunc = Callable[..., tuple[bytes, str]]


class BuildError(RuntimeError):
    pass


class SnapshotError(ValueError):
    pass


class ConversionError(ValueError):
    pass


class SourceError(RuntimeError):
    pass


@dataclass(frozen=True)
class SourceSnapshot:
    name: str
    url: str
    text: str
    sha256: str
    byte_count: int
    rows: list[dict[str, str]]


_HOST_LABEL_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z", re.ASCII)
_BAD_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]")
_PEM_BEGIN_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----", re.ASCII)
_BASE64_RE = re.compile(r"[A-Za-z0-9+/=]+\Z", re.ASCII)
_HEX_RE = re.compile(r"[0-9A-Fa-f]+\Z", re.ASCII)
_STATIC_KEY_HEADER = "-----BEGIN OpenVPN Static key V1-----"
_STATIC_KEY_FOOTER = "-----END OpenVPN Static key V1-----"
_TLS_CRYPT_V2_HEADER = "-----BEGIN OpenVPN tls-crypt-v2 client key-----"
_TLS_CRYPT_V2_FOOTER = "-----END OpenVPN tls-crypt-v2 client key-----"


def valid_remote_host(host: str) -> bool:
    host = host.strip()
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return "%" not in host
    except ValueError:
        name = host[:-1] if host.endswith(".") else host
        return 0 < len(name) <= 253 and all(
            _HOST_LABEL_RE.fullmatch(label) for label in name.split(".")
        )


def _normalize_cipher(name: str) -> str:
    value = name.strip().upper()
    if not value:
        return "AES-128-GCM"
    if value == "AES-CBC":
        return "AES-128-CBC"
    return value


def _normalize_auth(name: str) -> str:
    value = name.strip().upper()
    if not value:
        return "SHA256"
    if value == "SHA-1":
        return "SHA1"
    return value


def _normalize_proto(name: str) -> str:
    value = name.strip().lower()
    if value not in PROTOCOLS:
        raise ConversionError(f"unsupported OpenVPN protocol {name!r}")
    return PROTOCOLS[value]


def _pem_labels(text: str, what: str) -> list[str]:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    labels: list[str] = []
    index = 0
    while index < len(lines):
        match = _PEM_BEGIN_RE.fullmatch(lines[index])
        if not match:
            raise ConversionError(f"{what} has an invalid PEM header")
        label = match.group(1)
        footer = f"-----END {label}-----"
        body: list[str] = []
        index += 1
        while index < len(lines) and lines[index] != footer:
            if not _BASE64_RE.fullmatch(lines[index]):
                raise ConversionError(f"{what} contains invalid PEM data")
            body.append(lines[index])
            index += 1
        if index >= len(lines):
            raise ConversionError(f"{what} has an unterminated PEM block")
        if not body:
            raise ConversionError(f"{what} has an empty PEM block")
        try:
            base64.b64decode("".join(body), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ConversionError(f"{what} contains invalid base64 data") from exc
        labels.append(label)
        index += 1
    if not labels:
        raise ConversionError(f"{what} is empty")
    return labels


def _validate_certificate_block(text: str, what: str, *, multiple: bool) -> None:
    labels = _pem_labels(text, what)
    if any(label != "CERTIFICATE" for label in labels):
        raise ConversionError(f"{what} must contain only CERTIFICATE blocks")
    if not multiple and len(labels) != 1:
        raise ConversionError(f"{what} must contain exactly one certificate")


def _validate_private_key_block(text: str) -> None:
    labels = _pem_labels(text, "key")
    allowed = {"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"}
    if len(labels) != 1 or labels[0] not in allowed:
        raise ConversionError("key must contain one unencrypted private key")


def _validate_static_key_block(text: str, what: str) -> None:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) < 3 or lines[0] != _STATIC_KEY_HEADER or lines[-1] != _STATIC_KEY_FOOTER:
        raise ConversionError(f"{what} must be an inline OpenVPN static key")
    if any(not _HEX_RE.fullmatch(line) for line in lines[1:-1]):
        raise ConversionError(f"{what} contains invalid key data")
    try:
        raw = bytes.fromhex("".join(lines[1:-1]))
    except ValueError as exc:
        raise ConversionError(f"{what} contains invalid key data") from exc
    if len(raw) != 256:
        raise ConversionError(f"{what} must contain 256 key bytes")


def _validate_tls_crypt_v2_block(text: str) -> None:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if (
        len(lines) < 3
        or lines[0] != _TLS_CRYPT_V2_HEADER
        or lines[-1] != _TLS_CRYPT_V2_FOOTER
        or any(not _BASE64_RE.fullmatch(line) for line in lines[1:-1])
    ):
        raise ConversionError("tls-crypt-v2 must be an inline tls-crypt-v2 client key")
    try:
        raw = base64.b64decode("".join(lines[1:-1]), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConversionError("tls-crypt-v2 contains invalid base64 data") from exc
    if len(raw) <= 256:
        raise ConversionError("tls-crypt-v2 client key is missing its wrapped key")


def parse_ovpn_config(text: str) -> dict[str, Any]:
    if not isinstance(text, str) or not text:
        raise ConversionError("OpenVPN configuration is empty")
    if len(text.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise ConversionError("OpenVPN configuration is too large")
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if _BAD_CONTROL_RE.search(normalized):
        raise ConversionError("OpenVPN configuration contains a control character")

    blocks: dict[str, str] = {}
    directives: list[list[str]] = []
    current_block: str | None = None
    block_lines: list[str] = []

    for raw_line in normalized.split("\n"):
        if len(raw_line.encode("utf-8")) > MAX_CONFIG_LINE_BYTES:
            raise ConversionError("OpenVPN configuration line is too long")
        line = raw_line.strip()
        if current_block is not None:
            if line == f"</{current_block}>":
                if not block_lines:
                    raise ConversionError(f"inline <{current_block}> block is empty")
                blocks[current_block] = "\n".join(block_lines) + "\n"
                current_block = None
                block_lines = []
            elif line.startswith("</"):
                raise ConversionError(f"inline <{current_block}> block has a mismatched closing tag")
            elif line:
                block_lines.append(line)
            continue
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("<"):
            if not line.endswith(">") or len(line) < 3:
                raise ConversionError("malformed inline block tag")
            tag = line[1:-1]
            if tag not in INLINE_BLOCKS:
                raise ConversionError(f"unsupported inline block <{tag}>")
            if tag in blocks:
                raise ConversionError(f"duplicate inline block <{tag}>")
            current_block = tag
            block_lines = []
            continue
        directives.append(line.split())

    if current_block is not None:
        raise ConversionError(f"inline <{current_block}> block is not closed")

    remotes: list[tuple[str, int, str | None]] = []
    proto: str | None = None
    cipher_raw: str | None = None
    data_ciphers_raw: str | None = None
    data_ciphers_fallback_raw: str | None = None
    auth_raw: str | None = None
    key_direction: str | None = None
    comp_lzo: str | None = None
    ping: int | None = None
    ping_restart: int | None = None

    def single_arg(directive: str, args: list[str]) -> str:
        if len(args) != 1:
            raise ConversionError(f"{directive} expects one argument")
        return args[0]

    for tokens in directives:
        directive = tokens[0].removeprefix("--")
        args = tokens[1:]
        if directive == "remote":
            if len(args) not in {2, 3}:
                raise ConversionError("remote expects host, port, and optional protocol")
            host, port_text = args[0], args[1]
            if not valid_remote_host(host):
                raise ConversionError("remote host is invalid")
            if not re.fullmatch(r"[0-9]{1,5}", port_text, re.ASCII):
                raise ConversionError("remote port is invalid")
            port = int(port_text)
            if not 1 <= port <= 65535:
                raise ConversionError("remote port is out of range")
            remote_proto = _normalize_proto(args[2]) if len(args) == 3 else None
            remotes.append((host, port, remote_proto))
        elif directive == "proto":
            proto = _normalize_proto(single_arg(directive, args))
        elif directive == "dev":
            value = single_arg(directive, args)
            if not re.fullmatch(r"tun[0-9]*", value, re.ASCII):
                raise ConversionError("only TUN OpenVPN devices are supported")
        elif directive == "dev-type":
            if single_arg(directive, args) != "tun":
                raise ConversionError("only the TUN OpenVPN device type is supported")
        elif directive == "cipher":
            cipher_raw = single_arg(directive, args)
        elif directive == "data-ciphers":
            data_ciphers_raw = single_arg(directive, args)
        elif directive == "data-ciphers-fallback":
            data_ciphers_fallback_raw = single_arg(directive, args)
        elif directive == "auth":
            auth_raw = single_arg(directive, args)
        elif directive == "key-direction":
            value = single_arg(directive, args)
            if value not in {"0", "1"}:
                raise ConversionError("key-direction must be 0 or 1")
            key_direction = value
        elif directive == "comp-lzo":
            if len(args) > 1:
                raise ConversionError("comp-lzo expects at most one argument")
            value = (args[0] if args else "adaptive").lower()
            if value not in {"yes", "adaptive", "no"}:
                raise ConversionError("unsupported comp-lzo mode")
            comp_lzo = value
        elif directive in {"ping", "ping-restart"}:
            value_text = single_arg(directive, args)
            if not re.fullmatch(r"[0-9]{1,6}", value_text, re.ASCII):
                raise ConversionError(f"{directive} must be an integer number of seconds")
            value = int(value_text)
            if value > 86400:
                raise ConversionError(f"{directive} is too large")
            if directive == "ping":
                ping = value
            else:
                ping_restart = value
        elif directive in STATIC_BLOCKS:
            raise ConversionError(f"{directive} must be provided as an inline block")
        elif directive == "auth-user-pass":
            if args:
                raise ConversionError("auth-user-pass credential files are not supported")
        elif directive in IGNORED_DIRECTIVES:
            continue
        else:
            raise ConversionError(f"unsupported OpenVPN directive {directive!r}")

    if not remotes:
        raise ConversionError("OpenVPN configuration has no remote")
    for required in ("ca", "cert", "key"):
        if required not in blocks:
            raise ConversionError(f"OpenVPN configuration is missing inline <{required}>")

    _validate_certificate_block(blocks["ca"], "ca", multiple=True)
    _validate_certificate_block(blocks["cert"], "cert", multiple=False)
    _validate_private_key_block(blocks["key"])

    present_static = [name for name in STATIC_BLOCKS if name in blocks]
    if len(present_static) > 1:
        raise ConversionError("tls-auth, tls-crypt, and tls-crypt-v2 are mutually exclusive")
    if "tls-auth" in blocks or "tls-crypt" in blocks:
        for name in ("tls-auth", "tls-crypt"):
            if name in blocks:
                _validate_static_key_block(blocks[name], name)
    if "tls-crypt-v2" in blocks:
        _validate_tls_crypt_v2_block(blocks["tls-crypt-v2"])

    cipher = _normalize_cipher(cipher_raw or "")
    if cipher not in OPENVPN_CIPHERS:
        raise ConversionError(f"unsupported OpenVPN cipher {cipher!r}")

    data_ciphers: list[str] = []
    if data_ciphers_raw is not None:
        supplied = [
            _normalize_cipher(item)
            for item in data_ciphers_raw.split(":")
            if item.strip()
        ]
        supported = [item for item in supplied if item in OPENVPN_CIPHERS]
        if not supported:
            raise ConversionError("no supported OpenVPN data-ciphers remain")
        data_ciphers = list(dict.fromkeys(supported))

    data_ciphers_fallback: str | None = None
    if data_ciphers_fallback_raw is not None:
        data_ciphers_fallback = _normalize_cipher(data_ciphers_fallback_raw)
        if data_ciphers_fallback not in OPENVPN_CIPHERS:
            raise ConversionError(
                f"unsupported OpenVPN data-ciphers-fallback {data_ciphers_fallback!r}"
            )

    auth = _normalize_auth(auth_raw or "")
    if auth not in OPENVPN_AUTHS:
        raise ConversionError(f"unsupported OpenVPN auth {auth!r}")

    server, port, remote_proto = remotes[0]
    effective_proto = remote_proto or proto or "udp"
    node: dict[str, Any] = {
        "type": "openvpn",
        "server": server,
        "port": port,
        "proto": effective_proto,
        "cipher": cipher,
    }
    if data_ciphers:
        node["data-ciphers"] = data_ciphers
    if data_ciphers_fallback:
        node["data-ciphers-fallback"] = data_ciphers_fallback
    node["auth"] = auth
    if comp_lzo in {"yes", "adaptive"}:
        node["comp-lzo"] = comp_lzo
    if ping:
        node["ping"] = ping
    if ping_restart:
        node["ping-restart"] = ping_restart
    node["ca"] = blocks["ca"]
    node["cert"] = blocks["cert"]
    node["key"] = blocks["key"]
    for name in STATIC_BLOCKS:
        if name in blocks:
            node[name] = blocks[name]
    if "tls-auth" in blocks and key_direction in {"0", "1"}:
        node["key-direction"] = key_direction
    return node


def decode_ovpn_config(encoded: str) -> str:
    compact = "".join(str(encoded or "").split())
    if not compact:
        raise ConversionError("OpenVPN configuration is empty")
    if len(compact) > MAX_CONFIG_BYTES * 2:
        raise ConversionError("encoded OpenVPN configuration is too large")
    try:
        compact_bytes = compact.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ConversionError("OpenVPN configuration is not valid base64") from exc
    try:
        raw = base64.b64decode(compact_bytes, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConversionError("OpenVPN configuration is not valid base64") from exc
    if not raw or len(raw) > MAX_CONFIG_BYTES:
        raise ConversionError("decoded OpenVPN configuration size is invalid")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ConversionError("OpenVPN configuration is not valid UTF-8") from exc


def parse_vpngate_snapshot(text: str) -> list[dict[str, str]]:
    if text.startswith("\ufeff"):
        text = text[1:]
    if not text or len(text.encode("utf-8")) > MAX_SNAPSHOT_BYTES:
        raise SnapshotError("VPNGate snapshot size is invalid")
    lines = [line for line in text.splitlines() if line and not line.startswith("*")]
    if not lines:
        raise SnapshotError("VPNGate snapshot is empty")
    if lines[0].startswith("#"):
        lines[0] = lines[0][1:]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    fields = set(reader.fieldnames or [])
    missing = sorted(REQUIRED_COLUMNS - fields)
    if missing:
        raise SnapshotError(f"VPNGate snapshot is missing columns: {', '.join(missing)}")
    rows: list[dict[str, str]] = []
    for row in reader:
        if None in row:
            continue
        normalized = {
            str(key): (value if isinstance(value, str) else "")
            for key, value in row.items()
            if key is not None
        }
        ip = normalized.get("IP", "").strip()
        encoded = normalized.get("OpenVPN_ConfigData_Base64", "").strip()
        if not valid_remote_host(ip) or not encoded:
            continue
        normalized["IP"] = ip
        rows.append(normalized)
        if len(rows) > MAX_ROWS:
            raise SnapshotError("VPNGate snapshot contains too many rows")
    if not rows:
        raise SnapshotError("VPNGate snapshot contains no usable rows")
    return rows


def load_snapshot(
    *,
    timeout: float = 30.0,
    fetch: FetchFunc = download_bounded,
) -> SourceSnapshot:
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    try:
        data, _ = fetch(OFFICIAL_API_URL, timeout=timeout, max_bytes=MAX_SNAPSHOT_BYTES)
    except Exception as exc:
        raise SourceError(f"official API request failed: {exc}") from exc
    try:
        text = data.decode("utf-8-sig")
        rows = parse_vpngate_snapshot(text)
    except (UnicodeDecodeError, SnapshotError) as exc:
        raise SourceError(f"official API response is invalid: {exc}") from exc
    return SourceSnapshot(
        name="vpngate-official",
        url=OFFICIAL_API_URL,
        text=text,
        sha256=hashlib.sha256(data).hexdigest(),
        byte_count=len(data),
        rows=rows,
    )


def snapshot_source_meta(snapshot: SourceSnapshot) -> dict[str, Any]:
    return {
        "name": snapshot.name,
        "url": snapshot.url,
        "sha256": snapshot.sha256,
        "byte_count": snapshot.byte_count,
        "row_count": len(snapshot.rows),
    }


def _int_field(row: dict[str, str], key: str) -> int:
    try:
        return int(str(row.get(key, "")).strip())
    except (TypeError, ValueError):
        return 0


def build_candidates(
    rows: list[dict[str, str]], max_candidates: int
) -> tuple[list[dict[str, Any]], int, dict[str, int]]:
    if max_candidates < 1:
        raise ValueError("max_candidates must be positive")
    converted: list[tuple[int, dict[str, str], dict[str, Any]]] = []
    skipped: dict[str, int] = {}
    for index, row in enumerate(rows):
        try:
            config_text = decode_ovpn_config(row.get("OpenVPN_ConfigData_Base64", ""))
            proxy = parse_ovpn_config(config_text)
        except ConversionError as exc:
            reason = str(exc)
            skipped[reason] = skipped.get(reason, 0) + 1
            continue
        converted.append((index, row, proxy))

    if not converted:
        raise BuildError("no VPNGate rows could be converted to supported OpenVPN nodes")

    def rank_key(item: tuple[int, dict[str, str], dict[str, Any]]) -> tuple[Any, ...]:
        index, row, _ = item
        score = _int_field(row, "Score")
        speed = _int_field(row, "Speed")
        ping = _int_field(row, "Ping")
        return (
            -score,
            -speed,
            ping if ping > 0 else 10**9,
            row.get("HostName", ""),
            row.get("IP", ""),
            index,
        )

    converted.sort(key=rank_key)
    candidates: list[dict[str, Any]] = []
    for rank, (_, row, proxy) in enumerate(converted[:max_candidates], start=1):
        name = f"VPNGate-{rank:03d}"
        node = {"name": name, **proxy}
        info = {
            "name": name,
            "server": node["server"],
            "port": node["port"],
            "proto": node["proto"],
            "country": row.get("CountryShort", ""),
            "country_long": row.get("CountryLong", ""),
            "host_name": row.get("HostName", ""),
            "csv_score": _int_field(row, "Score"),
            "csv_ping": _int_field(row, "Ping"),
            "csv_speed": _int_field(row, "Speed"),
        }
        candidates.append({"name": name, "proxy": node, "info": info})
    return candidates, len(converted), skipped


def build_candidates_meta(
    snapshot: SourceSnapshot,
    candidates: list[dict[str, Any]],
    *,
    valid_node_count: int,
    skipped: dict[str, int],
    max_candidates: int,
    generated_at: str | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(),
        "source": snapshot_source_meta(snapshot),
        "valid_node_count": valid_node_count,
        "skipped": dict(sorted(skipped.items())),
        "max_candidates": max_candidates,
        "candidate_count": len(candidates),
        "candidates": [item["info"] for item in candidates],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Fetch VPNGate OVPN configs and build Clash OpenVPN candidates."
    )
    parser.add_argument("--output-dir", default="build", help="directory for candidate files")
    parser.add_argument(
        "--max-candidates",
        type=int,
        default=os.environ.get("MAX_CANDIDATES", str(DEFAULT_MAX_CANDIDATES)),
        help="candidate nodes kept for probing",
    )
    parser.add_argument("--timeout", type=float, default=30.0, help="HTTP timeout in seconds")
    args = parser.parse_args(argv)
    if not 1 <= args.max_candidates <= MAX_CANDIDATES_LIMIT:
        parser.error(f"--max-candidates must be between 1 and {MAX_CANDIDATES_LIMIT}")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        snapshot = load_snapshot(timeout=args.timeout)
        candidates, valid_count, skipped = build_candidates(snapshot.rows, args.max_candidates)
    except (SourceError, SnapshotError, BuildError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    output_dir = Path(args.output_dir)
    yaml_path = output_dir / "candidates.yaml"
    meta_path = output_dir / "candidates.meta.json"
    meta = build_candidates_meta(
        snapshot,
        candidates,
        valid_node_count=valid_count,
        skipped=skipped,
        max_candidates=args.max_candidates,
    )
    atomic_write_text(
        yaml_path,
        dump_provider_yaml(
            [item["proxy"] for item in candidates],
            header="Candidate pool generated from VPNGate; probe with Concord before publishing.",
        ),
    )
    atomic_write_json(meta_path, meta)

    for reason, count in sorted(skipped.items()):
        print(f"skipped {count}: {reason}", file=sys.stderr)
    print(
        f"source={snapshot.name} rows={len(snapshot.rows)} valid={valid_count} "
        f"candidates={len(candidates)} output={output_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
