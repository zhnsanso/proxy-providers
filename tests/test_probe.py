from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
import urllib.parse
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import yaml

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import common  # noqa: E402
import test_provider as tp  # noqa: E402


def make_candidate(index: int) -> tp.Candidate:
    name = f"VPNGate-{index:03d}"
    proxy = {
        "name": name,
        "type": "openvpn",
        "server": f"203.0.113.{index}",
        "port": 443,
        "proto": "tcp",
        "cipher": "AES-128-CBC",
        "data-ciphers": ["AES-128-CBC"],
        "auth": "SHA1",
        "ca": "CA\n",
        "cert": "CERT\n",
        "key": "KEY\n",
    }
    info = {
        "name": name,
        "server": proxy["server"],
        "port": 443,
        "proto": "tcp",
        "country": "JP",
        "host_name": f"host-{index}",
    }
    return tp.Candidate(name=name, proxy=proxy, info=info)


class SelectionTests(unittest.TestCase):
    def test_select_best_sorts_positive_delays_and_renames(self) -> None:
        candidates = [make_candidate(i) for i in range(1, 13)]
        delays = {
            "VPNGate-001": 300,
            "VPNGate-002": 50,
            "VPNGate-003": 50,
            "VPNGate-004": 100,
            "VPNGate-005": 10,
            "VPNGate-006": 10,
            "VPNGate-007": 200,
            "VPNGate-008": 0,
            "VPNGate-009": -1,
            "VPNGate-010": 400,
            "VPNGate-011": 75,
            "VPNGate-012": 500,
            "unknown": 1,
        }
        selected = tp.select_best(candidates, delays, 10)
        self.assertEqual(len(selected), 10)
        self.assertEqual(
            [item["delay_ms"] for item in selected],
            [10, 10, 50, 50, 75, 100, 200, 300, 400, 500],
        )
        self.assertEqual(
            [item["candidate"].name for item in selected],
            [
                "VPNGate-005",
                "VPNGate-006",
                "VPNGate-002",
                "VPNGate-003",
                "VPNGate-011",
                "VPNGate-004",
                "VPNGate-007",
                "VPNGate-001",
                "VPNGate-010",
                "VPNGate-012",
            ],
        )
        self.assertEqual(
            [item["proxy"]["name"] for item in selected],
            [f"VPNGate-{i:02d}" for i in range(1, 11)],
        )
        self.assertEqual(selected[0]["proxy"]["server"], "203.0.113.5")
        self.assertEqual(candidates[4].proxy["name"], "VPNGate-005")

        top3 = tp.select_best(candidates, delays, 3)
        self.assertEqual(len(top3), 3)
        self.assertEqual([item["candidate"].name for item in top3], ["VPNGate-005", "VPNGate-006", "VPNGate-002"])
        self.assertEqual([item["proxy"]["name"] for item in top3], ["VPNGate-01", "VPNGate-02", "VPNGate-03"])

    def test_select_best_ignores_invalid_values(self) -> None:
        candidates = [make_candidate(1), make_candidate(2), make_candidate(3)]
        delays = {
            "VPNGate-001": True,
            "VPNGate-002": "12",
            "VPNGate-003": float("nan"),
        }
        self.assertEqual(tp.select_best(candidates, delays, 10), [])
        self.assertEqual(tp.select_best(candidates, {}, 10), [])
        with self.assertRaises(ValueError):
            tp.select_best(candidates, {}, 0)
        with self.assertRaises(ValueError):
            tp.select_best(candidates, {}, 100)


class ProfileTests(unittest.TestCase):
    def test_build_probe_profile_is_minimal_and_isolated(self) -> None:
        candidates = [make_candidate(1), make_candidate(2)]
        profile = tp.build_probe_profile(
            [candidate.proxy for candidate in candidates],
            port=19090,
            secret="s3cret",
            group="Probe Group",
        )
        self.assertEqual(profile["mode"], "rule")
        self.assertEqual(profile["mixed-port"], 0)
        self.assertEqual(profile["external-controller"], "127.0.0.1:19090")
        self.assertEqual(profile["secret"], "s3cret")
        self.assertEqual(profile["proxy-groups"], [{"name": "Probe Group", "type": "select", "proxies": ["VPNGate-001", "VPNGate-002"]}])
        self.assertEqual(profile["rules"], ["MATCH,DIRECT"])
        self.assertNotIn("tun", profile)
        profile["proxies"][0]["name"] = "changed"
        self.assertEqual(candidates[0].proxy["name"], "VPNGate-001")

        with self.assertRaises(ValueError):
            tp.build_probe_profile([], port=19090, secret="s")
        duplicate = dict(candidates[0].proxy)
        with self.assertRaises(ValueError):
            tp.build_probe_profile([candidates[0].proxy, duplicate], port=19090, secret="s")
        bad_type = dict(candidates[0].proxy, type="ss")
        with self.assertRaises(ValueError):
            tp.build_probe_profile([bad_type], port=19090, secret="s")

    def test_build_probe_profile_yaml_roundtrip(self) -> None:
        candidates = [make_candidate(1)]
        profile = tp.build_probe_profile([candidates[0].proxy], port=19090, secret="s")
        text = common.dump_yaml(profile)
        parsed = yaml.safe_load(text)
        self.assertEqual(parsed["proxy-groups"][0]["proxies"], ["VPNGate-001"])
        self.assertEqual(parsed["proxies"][0]["ca"], "CA\n")


class CandidateFilesTests(unittest.TestCase):
    def write_candidate_files(self, directory: Path, candidates: list[tp.Candidate], meta_overrides: dict | None = None) -> tuple[Path, Path]:
        yaml_path = directory / "candidates.yaml"
        meta_path = directory / "candidates.meta.json"
        common.atomic_write_text(yaml_path, common.dump_provider_yaml([candidate.proxy for candidate in candidates]))
        meta = {
            "schema_version": 1,
            "source": {"name": "unit-test"},
            "candidates": [candidate.info for candidate in candidates],
        }
        if meta_overrides:
            meta.update(meta_overrides)
        common.atomic_write_json(meta_path, meta)
        return yaml_path, meta_path

    def test_load_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            candidates = [make_candidate(1), make_candidate(2)]
            yaml_path, meta_path = self.write_candidate_files(directory, candidates)
            loaded, meta = tp.load_candidates(yaml_path, meta_path)
            self.assertEqual([item.name for item in loaded], ["VPNGate-001", "VPNGate-002"])
            self.assertEqual(meta["source"], {"name": "unit-test"})
            self.assertEqual(loaded[0].proxy["ca"], "CA\n")

            bad_yaml, bad_meta = self.write_candidate_files(
                directory, candidates, {"candidates": [candidates[0].info, candidates[0].info]}
            )
            with self.assertRaisesRegex(tp.ProbeError, "mismatched"):
                tp.load_candidates(bad_yaml, bad_meta)

            bad_yaml, bad_meta = self.write_candidate_files(directory, candidates, {"candidates": [candidates[0].info]})
            with self.assertRaisesRegex(tp.ProbeError, "different candidate counts"):
                tp.load_candidates(bad_yaml, bad_meta)

            with self.assertRaisesRegex(tp.ProbeError, "cannot read"):
                tp.load_candidates(directory / "missing.yaml", meta_path)

            bad_type = [candidates[0], tp.Candidate(candidates[1].name, dict(candidates[1].proxy, type="ss"), candidates[1].info)]
            bad_yaml, bad_meta = self.write_candidate_files(directory, bad_type)
            with self.assertRaisesRegex(tp.ProbeError, "not an openvpn"):
                tp.load_candidates(bad_yaml, bad_meta)


class ControllerRequestTests(unittest.TestCase):
    def test_fetch_group_delays_builds_query_and_filters_response(self) -> None:
        body = json.dumps(
            {
                "VPNGate-001": 123,
                "VPNGate-002": 0,
                "VPNGate-003": -1,
                "VPNGate-004": True,
                "VPNGate-005": 45.9,
                "Unrelated": 20,
            }
        ).encode("utf-8")
        with mock.patch.object(tp, "_http_get", return_value=(200, body)) as request:
            delays = tp.fetch_group_delays(
                port=9090,
                secret="sec",
                group="Probe Group",
                test_url="https://example.test/generate_204?x=1",
                timeout_ms=5000,
                candidate_names=["VPNGate-001", "VPNGate-002", "VPNGate-003", "VPNGate-004", "VPNGate-005"],
                overall_timeout=42.0,
            )
        self.assertEqual(delays, {"VPNGate-001": 123, "VPNGate-005": 45})
        url, secret, timeout = request.call_args.args
        self.assertEqual(secret, "sec")
        self.assertEqual(timeout, 42.0)
        parsed = urllib.parse.urlsplit(url)
        self.assertEqual(parsed.netloc, "127.0.0.1:9090")
        self.assertEqual(parsed.path, "/group/Probe%20Group/delay")
        query = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(query["url"], ["https://example.test/generate_204?x=1"])
        self.assertEqual(query["timeout"], ["5000"])

    def test_fetch_group_delays_handles_error_statuses(self) -> None:
        with mock.patch.object(tp, "_http_get", return_value=(504, b"all proxies timeout")):
            self.assertEqual(tp.fetch_group_delays(1, "s", "G", "https://e.test", 100, ["a"], 5.0), {})
        with mock.patch.object(tp, "_http_get", return_value=(500, b"boom")):
            with self.assertRaisesRegex(tp.ProbeError, "HTTP 500"):
                tp.fetch_group_delays(1, "s", "G", "https://e.test", 100, ["a"], 5.0)
        with mock.patch.object(tp, "_http_get", return_value=(200, b"[]")):
            with self.assertRaisesRegex(tp.ProbeError, "JSON object"):
                tp.fetch_group_delays(1, "s", "G", "https://e.test", 100, ["a"], 5.0)
        with mock.patch.object(tp, "_http_get", return_value=(200, b"not json")):
            with self.assertRaisesRegex(tp.ProbeError, "valid JSON"):
                tp.fetch_group_delays(1, "s", "G", "https://e.test", 100, ["a"], 5.0)

    def test_wait_for_controller(self) -> None:
        class FakeProcess:
            def __init__(self, returncode: int | None = None) -> None:
                self.returncode = returncode

            def poll(self) -> int | None:
                return self.returncode

        proc = FakeProcess()
        with mock.patch.object(
            tp,
            "_http_get",
            side_effect=[OSError("not ready"), (200, b'{"meta": true, "version": "v0.1.1+3"}')],
        ):
            version = tp.wait_for_controller(19090, "secret", proc, timeout=2.0)
        self.assertEqual(version, "v0.1.1+3")

        with mock.patch.object(tp, "_http_get", return_value=(401, b"unauthorized")):
            with self.assertRaisesRegex(tp.ProbeError, "rejected"):
                tp.wait_for_controller(19090, "secret", proc, timeout=2.0)

        exited = FakeProcess(returncode=7)
        with self.assertRaisesRegex(tp.ProbeError, "exited during startup with code 7"):
            tp.wait_for_controller(19090, "secret", exited, timeout=2.0)

        with mock.patch.object(tp, "_http_get", side_effect=OSError("still down")):
            with self.assertRaisesRegex(tp.ProbeError, "was not ready"):
                tp.wait_for_controller(19090, "secret", proc, timeout=0.0)


class ProbeNodesTests(unittest.TestCase):
    def test_rejects_empty_candidates_and_missing_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "concord-missing"
            with self.assertRaisesRegex(tp.ProbeError, "at least one candidate"):
                tp.probe_nodes(missing, [], test_url="https://example.test", timeout_ms=1000)
            with self.assertRaisesRegex(tp.ProbeError, "not found"):
                tp.probe_nodes(
                    missing,
                    [make_candidate(1).proxy],
                    test_url="https://example.test",
                    timeout_ms=1000,
                )


class MainFlowTests(unittest.TestCase):
    def test_main_writes_provider_and_meta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            candidates = [make_candidate(1), make_candidate(2)]
            yaml_path = directory / "candidates.yaml"
            meta_path = directory / "candidates.meta.json"
            common.atomic_write_text(yaml_path, common.dump_provider_yaml([item.proxy for item in candidates]))
            common.atomic_write_json(
                meta_path,
                {
                    "schema_version": 1,
                    "source": {"name": "unit-test", "url": "https://example.test/feed"},
                    "candidates": [item.info for item in candidates],
                },
            )
            output_dir = directory / "dist"
            with mock.patch.object(
                tp,
                "probe_nodes",
                return_value=({"VPNGate-001": 120, "VPNGate-002": 50}, "v0.1.1+3"),
            ), redirect_stdout(io.StringIO()):
                rc = tp.main(
                    [
                        "--concord",
                        "concord",
                        "--candidates",
                        str(yaml_path),
                        "--candidates-meta",
                        str(meta_path),
                        "--output-dir",
                        str(output_dir),
                        "--max-nodes",
                        "1",
                        "--test-url",
                        "https://example.test/generate_204",
                        "--timeout-ms",
                        "2500",
                    ]
                )
            self.assertEqual(rc, 0)
            provider = yaml.safe_load((output_dir / "vpngate.yaml").read_text(encoding="utf-8"))
            self.assertEqual(len(provider["proxies"]), 1)
            self.assertEqual(provider["proxies"][0]["name"], "VPNGate-01")
            self.assertEqual(provider["proxies"][0]["server"], "203.0.113.2")
            meta = json.loads((output_dir / "vpngate.meta.json").read_text(encoding="utf-8"))
            self.assertEqual(meta["counts"], {"candidates": 2, "passed": 2, "failed": 0, "selected": 1})
            self.assertEqual(meta["source"]["name"], "unit-test")
            self.assertEqual(meta["probe"]["version"], "v0.1.1+3")
            self.assertEqual(meta["probe"]["timeout_ms"], 2500)
            self.assertEqual(
                meta["selected"],
                [
                    {
                        "name": "VPNGate-01",
                        "candidate": "VPNGate-002",
                        "delay_ms": 50,
                        "server": "203.0.113.2",
                        "port": 443,
                        "proto": "tcp",
                        "country": "JP",
                        "host_name": "host-2",
                    }
                ],
            )

    def test_main_removes_stale_outputs_when_nothing_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            candidates = [make_candidate(1)]
            yaml_path = directory / "candidates.yaml"
            meta_path = directory / "candidates.meta.json"
            common.atomic_write_text(yaml_path, common.dump_provider_yaml([candidates[0].proxy]))
            common.atomic_write_json(
                meta_path,
                {
                    "schema_version": 1,
                    "source": {"name": "unit-test"},
                    "candidates": [candidates[0].info],
                },
            )
            output_dir = directory / "dist"
            output_dir.mkdir()
            (output_dir / "vpngate.yaml").write_text("stale", encoding="utf-8")
            (output_dir / "vpngate.meta.json").write_text("{}", encoding="utf-8")
            stderr = io.StringIO()
            with mock.patch.object(tp, "probe_nodes", return_value=({}, "v0.1.1+3")), mock.patch.object(sys, "stderr", stderr):
                rc = tp.main(
                    [
                        "--concord",
                        "concord",
                        "--candidates",
                        str(yaml_path),
                        "--candidates-meta",
                        str(meta_path),
                        "--output-dir",
                        str(output_dir),
                    ]
                )
            self.assertEqual(rc, 1)
            self.assertFalse((output_dir / "vpngate.yaml").exists())
            self.assertFalse((output_dir / "vpngate.meta.json").exists())
            self.assertIn("0 of 1 candidates passed", stderr.getvalue())

    def test_parse_args_rejects_bad_values(self) -> None:
        with mock.patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaises(SystemExit):
                tp.parse_args([])
            with self.assertRaises(SystemExit):
                tp.parse_args(["--concord", "c", "--test-url", "ftp://example.test"])
            with self.assertRaises(SystemExit):
                tp.parse_args(["--concord", "c", "--max-nodes", "100"])
            with self.assertRaises(SystemExit):
                tp.parse_args(["--concord", "c", "--timeout-ms", "10"])


if __name__ == "__main__":
    unittest.main()
