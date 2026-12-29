from __future__ import annotations

import base64
import csv
import hashlib
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

import yaml

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import build  # noqa: E402
import common  # noqa: E402

FIELDNAMES = [
    "HostName",
    "IP",
    "Score",
    "Ping",
    "Speed",
    "CountryLong",
    "CountryShort",
    "NumVpnSessions",
    "OpenVPN_ConfigData_Base64",
]
STATIC_KEY_BODY = "\n".join(["ab" * 32] * 8)


def pem_block(label: str, payload: bytes) -> str:
    encoded = base64.b64encode(payload).decode("ascii")
    lines = [encoded[i : i + 64] for i in range(0, len(encoded), 64)]
    return "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----"])


def make_ovpn(
    *,
    proto: str = "tcp",
    remote: str = "203.0.113.10 443",
    cipher: str = "AES-128-CBC",
    auth: str = "SHA1",
    extra: str = "",
) -> str:
    text = "\n".join(
        [
            "client",
            "dev tun",
            f"proto {proto}",
            f"remote {remote}",
            f"cipher {cipher}",
            f"data-ciphers {cipher}",
            f"auth {auth}",
            "resolv-retry infinite",
            "nobind",
            "persist-key",
            "persist-tun",
            "verb 3",
        ]
    )
    text += "\n" + extra
    text += (
        f"<ca>\n{pem_block('CERTIFICATE', b'ca bytes')}\n</ca>\n"
        f"<cert>\n{pem_block('CERTIFICATE', b'cert bytes')}\n</cert>\n"
        f"<key>\n{pem_block('RSA PRIVATE KEY', b'key bytes')}\n</key>\n"
    )
    return text


def encode_ovpn(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_row(
    ip: str,
    ovpn_text: str,
    *,
    host: str = "node",
    score: int = 100,
    ping: int = 20,
    speed: int = 1000,
    country: str = "JP",
) -> dict[str, str]:
    return {
        "HostName": host,
        "IP": ip,
        "Score": str(score),
        "Ping": str(ping),
        "Speed": str(speed),
        "CountryLong": "Japan",
        "CountryShort": country,
        "NumVpnSessions": "5",
        "OpenVPN_ConfigData_Base64": encode_ovpn(ovpn_text) if ovpn_text else "",
    }


def make_snapshot(rows: list[dict[str, str]], *, official_prefix: bool = False) -> str:
    buffer = io.StringIO()
    if official_prefix:
        buffer.write("*vpn_servers\n")
    writer = csv.DictWriter(buffer, fieldnames=FIELDNAMES, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    lines = buffer.getvalue().splitlines()
    header_index = 1 if official_prefix else 0
    lines[header_index] = "#" + lines[header_index]
    return "\n".join(lines) + "\n"


class OvpnConversionTests(unittest.TestCase):
    def test_maps_basic_fields_and_normalizes_aes_cbc(self) -> None:
        node = build.parse_ovpn_config(make_ovpn(cipher="AES-CBC", auth="SHA-1"))
        self.assertEqual(node["type"], "openvpn")
        self.assertEqual(node["server"], "203.0.113.10")
        self.assertEqual(node["port"], 443)
        self.assertEqual(node["proto"], "tcp")
        self.assertEqual(node["cipher"], "AES-128-CBC")
        self.assertEqual(node["data-ciphers"], ["AES-128-CBC"])
        self.assertEqual(node["auth"], "SHA1")
        self.assertNotIn("name", node)
        self.assertTrue(node["ca"].startswith("-----BEGIN CERTIFICATE-----\n"))
        self.assertTrue(node["ca"].endswith("-----END CERTIFICATE-----\n"))
        self.assertTrue(node["key"].startswith("-----BEGIN RSA PRIVATE KEY-----\n"))

    def test_remote_protocol_override_and_data_cipher_filtering(self) -> None:
        text = make_ovpn(
            proto="udp",
            remote="198.51.100.7 1194 tcp4-client",
            cipher="AES-256-GCM",
            auth="sha256",
        ).replace(
            "data-ciphers AES-256-GCM",
            "data-ciphers AES-256-GCM:BF-CBC:AES-256-GCM:AES-128-CBC",
        )
        node = build.parse_ovpn_config(text)
        self.assertEqual(node["server"], "198.51.100.7")
        self.assertEqual(node["port"], 1194)
        self.assertEqual(node["proto"], "tcp")
        self.assertEqual(node["cipher"], "AES-256-GCM")
        self.assertEqual(node["data-ciphers"], ["AES-256-GCM", "AES-128-CBC"])
        self.assertEqual(node["auth"], "SHA256")

    def test_validates_inline_blocks_and_static_key(self) -> None:
        tls_auth = (
            "<tls-auth>\n"
            "-----BEGIN OpenVPN Static key V1-----\n"
            f"{STATIC_KEY_BODY}\n"
            "-----END OpenVPN Static key V1-----\n"
            "</tls-auth>\n"
        )
        extra = "comp-lzo adaptive\nping 10\nping-restart 60\nkey-direction 1\n" + tls_auth
        node = build.parse_ovpn_config(make_ovpn(extra=extra))
        self.assertEqual(node["key-direction"], "1")
        self.assertEqual(node["comp-lzo"], "adaptive")
        self.assertEqual(node["ping"], 10)
        self.assertEqual(node["ping-restart"], 60)
        self.assertIn("-----BEGIN OpenVPN Static key V1-----", node["tls-auth"])

        tls_crypt = tls_auth.replace("tls-auth", "tls-crypt")
        with self.assertRaisesRegex(build.ConversionError, "mutually exclusive"):
            build.parse_ovpn_config(make_ovpn(extra=extra + tls_crypt))

        short_key = (
            "<tls-auth>\n"
            "-----BEGIN OpenVPN Static key V1-----\n"
            "abcd\n"
            "-----END OpenVPN Static key V1-----\n"
            "</tls-auth>\n"
        )
        with self.assertRaisesRegex(build.ConversionError, "256 key bytes"):
            build.parse_ovpn_config(make_ovpn(extra=short_key))

    def test_rejects_unsafe_or_incomplete_configurations(self) -> None:
        bad_extras = {
            "script-security": "script-security 2\n",
            "up script": "up /tmp/evil.sh\n",
            "plugin": "plugin evil.so\n",
            "credential file": "auth-user-pass creds.txt\n",
            "unknown directive": "redirect-gateway def1\n",
            "unsupported cipher": make_ovpn(cipher="BF-CBC"),
            "unsupported auth": make_ovpn(auth="MD4"),
            "tap device": make_ovpn().replace("dev tun", "dev tap"),
            "missing key": make_ovpn().split("<key>")[0],
            "unclosed block": make_ovpn().replace("</ca>", ""),
            "mismatched footer": make_ovpn().replace("</cert>", "</ca>"),
            "empty static key": (
                "<tls-auth>\n"
                "-----BEGIN OpenVPN Static key V1-----\n"
                "-----END OpenVPN Static key V1-----\n"
                "</tls-auth>\n"
            ),
        }
        for label, extra in bad_extras.items():
            with self.subTest(label=label):
                text = make_ovpn(extra=extra) if label in {"script-security", "up script", "plugin", "credential file", "unknown directive", "empty static key"} else extra
                with self.assertRaises(build.ConversionError):
                    build.parse_ovpn_config(text)

        with self.assertRaisesRegex(build.ConversionError, "base64"):
            build.decode_ovpn_config("not base64!")

    def test_yaml_roundtrips_multiline_blocks(self) -> None:
        node = build.parse_ovpn_config(make_ovpn())
        node = {"name": "VPNGate-001", **node}
        text = common.dump_provider_yaml([node], header="test header")
        self.assertTrue(text.startswith("# test header\nproxies:\n"))
        parsed = yaml.safe_load(text)
        self.assertEqual(parsed["proxies"], [node])
        self.assertIn("  - name: VPNGate-001", text)
        self.assertIn("ca: |", text)


class SnapshotTests(unittest.TestCase):
    def test_parses_official_prefix_and_skips_bad_rows(self) -> None:
        valid = make_row("203.0.113.10", make_ovpn())
        invalid_ip = dict(valid, IP="not a host")
        empty_config = dict(valid, IP="203.0.113.11", OpenVPN_ConfigData_Base64="")
        text = make_snapshot([valid, invalid_ip, empty_config], official_prefix=True)
        rows = build.parse_vpngate_snapshot(text)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["IP"], "203.0.113.10")
        self.assertEqual(rows[0]["CountryShort"], "JP")

    def test_rejects_missing_columns_and_empty_input(self) -> None:
        with self.assertRaisesRegex(build.SnapshotError, "size"):
            build.parse_vpngate_snapshot("")
        with self.assertRaisesRegex(build.SnapshotError, "missing columns"):
            build.parse_vpngate_snapshot("#HostName,IP\nfoo,1.2.3.4\n")
        with self.assertRaisesRegex(build.SnapshotError, "no usable rows"):
            build.parse_vpngate_snapshot(
                "#" + ",".join(FIELDNAMES) + "\n" + "," * (len(FIELDNAMES) - 1) + "\n"
            )

    def test_build_candidates_ranks_and_limits(self) -> None:
        rows = [
            make_row("203.0.113.10", make_ovpn(remote="203.0.113.10 443"), host="a", score=100, speed=10, ping=50),
            make_row("203.0.113.11", make_ovpn(remote="203.0.113.11 443"), host="b", score=200, speed=5, ping=30),
            make_row("203.0.113.12", make_ovpn(remote="203.0.113.12 443"), host="c", score=200, speed=20, ping=80),
            make_row("203.0.113.13", make_ovpn(remote="203.0.113.13 443"), host="d", score=200, speed=20, ping=60, country="KR"),
            make_row("203.0.113.14", "not-base64!", host="bad-config", score=999),
        ]
        parsed = build.parse_vpngate_snapshot(make_snapshot(rows))
        candidates, valid_count, skipped = build.build_candidates(parsed, 2)
        self.assertEqual(valid_count, 4)
        self.assertEqual(sum(skipped.values()), 1)
        self.assertEqual([item["name"] for item in candidates], ["VPNGate-001", "VPNGate-002"])
        self.assertEqual(
            [item["proxy"]["server"] for item in candidates],
            ["203.0.113.13", "203.0.113.12"],
        )
        self.assertEqual(candidates[0]["info"]["country"], "KR")
        self.assertEqual(candidates[0]["info"]["csv_score"], 200)
        self.assertEqual(candidates[0]["proxy"]["name"], "VPNGate-001")
        self.assertEqual(candidates[0]["proxy"]["type"], "openvpn")

    def test_build_candidates_without_valid_nodes_fails(self) -> None:
        row = make_row("203.0.113.10", "unsupported-config")
        parsed = build.parse_vpngate_snapshot(make_snapshot([row]))
        with self.assertRaisesRegex(build.BuildError, "no VPNGate rows"):
            build.build_candidates(parsed, 10)


class OfficialSourceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.csv_text = make_snapshot([make_row("203.0.113.10", make_ovpn())])
        self.csv_bytes = self.csv_text.encode("utf-8")

    def fake_fetch(self, value: object):
        calls: list[str] = []

        def fetch(url: str, *, timeout: float, max_bytes: int, headers=None):
            calls.append(url)
            if isinstance(value, Exception):
                raise value
            assert isinstance(value, bytes)
            return value, url

        return fetch, calls

    def test_load_snapshot_uses_official_api_only(self) -> None:
        official_bytes = self.csv_text.replace("203.0.113.10", "203.0.113.99").encode("utf-8")
        fetch, calls = self.fake_fetch(official_bytes)
        snapshot = build.load_snapshot(timeout=10.0, fetch=fetch)
        self.assertEqual(snapshot.name, "vpngate-official")
        self.assertEqual(snapshot.url, build.OFFICIAL_API_URL)
        self.assertEqual(snapshot.sha256, hashlib.sha256(official_bytes).hexdigest())
        self.assertEqual(snapshot.byte_count, len(official_bytes))
        self.assertEqual(len(snapshot.rows), 1)
        self.assertEqual(snapshot.rows[0]["IP"], "203.0.113.99")
        self.assertEqual(calls, [build.OFFICIAL_API_URL])

        self.assertEqual(
            build.snapshot_source_meta(snapshot),
            {
                "name": "vpngate-official",
                "url": build.OFFICIAL_API_URL,
                "sha256": snapshot.sha256,
                "byte_count": len(official_bytes),
                "row_count": 1,
            },
        )

    def test_load_snapshot_reports_transport_and_payload_errors(self) -> None:
        fetch, calls = self.fake_fetch(OSError("offline"))
        with self.assertRaisesRegex(build.SourceError, "request failed.*offline"):
            build.load_snapshot(fetch=fetch)
        self.assertEqual(calls, [build.OFFICIAL_API_URL])

        fetch, _ = self.fake_fetch(b"\xff\xfe")
        with self.assertRaisesRegex(build.SourceError, "invalid"):
            build.load_snapshot(fetch=fetch)

        fetch, _ = self.fake_fetch(b"#HostName,IP\nfoo,1.2.3.4\n")
        with self.assertRaisesRegex(build.SourceError, "invalid.*missing columns"):
            build.load_snapshot(fetch=fetch)

        with self.assertRaises(ValueError):
            build.load_snapshot(timeout=0, fetch=lambda *a, **k: (b"", ""))

    def test_parse_args_has_no_mirror_options(self) -> None:
        args = build.parse_args([])
        self.assertFalse(hasattr(args, "source"))
        self.assertFalse(hasattr(args, "max_source_age"))
        with mock.patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaises(SystemExit):
                build.parse_args(["--source", "mirror"])


if __name__ == "__main__":
    unittest.main()
