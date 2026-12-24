"""Run with `python3 -m unittest discover tooling/side-by-side`."""

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import side_by_side as sbs

RAW = {
    "name": "run",
    "network": "sepolia",
    "checkpoint_sync_url": "https://checkpoint.example/",
    "client": [
        {"name": "main", "kind": "ethlambda", "image": "ethlambda:main"},
        {"name": "pr", "kind": "ethlambda", "image": "ethlambda:pr"},
    ],
}
CLOCK = sbs.Clock(genesis=1000, seconds_per_slot=12)


def raw(**client):
    config = copy.deepcopy(RAW)
    config["client"][1].update(client)
    return config


class ConfigTest(unittest.TestCase):
    def rejects(self, config, message):
        with self.assertRaisesRegex(sbs.Error, message):
            sbs.parse_config(config)

    def test_example(self):
        cfg = sbs.load_config(Path(__file__).with_name("example.toml"))
        self.assertEqual([client.name for client in cfg.clients], ["main", "pr", "nimbus", "grandine"])

    def test_two_builds_of_one_client(self):
        main, pr = sbs.parse_config(raw(extra_args=["--x", "{network}{}"])).clients
        self.assertNotEqual((main.container, main.p2p_port), (pr.container, pr.p2p_port))
        self.assertIn("https://checkpoint.example", main.args)
        self.assertEqual(pr.args[-2:], ["--x", "sepolia{}"])

    def test_every_template_renders(self):
        for kind, template in sbs.BEACON_KINDS.items():
            if kind == "custom":
                continue
            for engine in sbs.EXECUTION_KINDS.keys() - {"custom"}:
                client = sbs.parse_config(raw(kind=kind, execution={"kind": engine, "image": "el"})).clients[1]
                rendered = client.args + (client.entrypoint or []) + client.execution.args
                self.assertFalse([arg for arg in rendered if "{" in arg], kind)

    def test_engines_are_never_shared(self):
        config = raw(execution={"kind": "geth", "image": "geth"})
        config["client"][0]["execution"] = {"kind": "geth", "image": "geth"}
        urls = [arg for client in sbs.parse_config(config).clients for arg in client.args if ":8551" in arg]
        self.assertEqual(len(set(urls)), 2)
        for flag in (["--execution-endpoint", "http://el:8551"], ["--ee-endpoint=http://el:8551"]):
            self.rejects(raw(extra_args=flag), "fight over its fork choice")

    def test_execution_client_required(self):
        for kind in ("lighthouse", "teku", "lodestar", "prysm"):
            self.rejects(raw(kind=kind), r"needs a \[client.execution\]")

    def test_custom_client(self):
        self.rejects(raw(kind="custom"), "needs `args`")
        client = sbs.parse_config(raw(kind="custom", args=["--port={api_port}"])).clients[1]
        self.assertEqual(client.args, ["--port=5052"])
        self.rejects(raw(kind="custom", args=["x"], execution={"kind": "geth", "image": "geth"}), "engine_url")

    def test_mistakes(self):
        self.rejects(raw(name="main"), "used twice")
        self.rejects(raw(name="Main"), "a name is")
        self.rejects(raw(name="main-el"), "a name is")
        self.rejects(raw(kind="besu"), "unknown kind")
        self.rejects(raw(images="x"), "unknown keys images")
        self.rejects(raw(image=""), "non-empty")
        self.rejects(raw(args="--flag"), "must be a list")
        self.rejects({**RAW, "client": []}, "at least one")
        self.rejects({**RAW, "p2p_port_base": 80}, "p2p_port_base")


class DockerTest(unittest.TestCase):
    def test_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(sbs.docker_socket({}, root), "/var/run/docker.sock")
            self.assertEqual(sbs.docker_socket({"DOCKER_HOST": "unix:///a.sock"}, root), "/a.sock")
            with self.assertRaisesRegex(sbs.Error, "local Docker"):
                sbs.docker_socket({"DOCKER_HOST": "ssh://host"}, root)

            (root / "config.json").write_text('{"currentContext": "desk"}')
            with self.assertRaisesRegex(sbs.Error, "not found"):
                sbs.docker_socket({}, root)
            meta = root / "contexts/meta" / hashlib.sha256(b"desk").hexdigest()
            meta.mkdir(parents=True)
            (meta / "meta.json").write_text(json.dumps({"Endpoints": {"docker": {"Host": "unix:///desk.sock"}}}))
            self.assertEqual(sbs.docker_socket({}, root), "/desk.sock")
            self.assertEqual(sbs.docker_socket({"DOCKER_CONTEXT": "default"}, root), "/var/run/docker.sock")

    def test_apis_stay_on_loopback(self):
        cfg = sbs.parse_config({**raw(execution={"kind": "geth", "image": "geth"}), "publish_p2p": True})
        for node in cfg.nodes():
            for port, bindings in sbs.container_spec(cfg, node)["HostConfig"]["PortBindings"].items():
                public = int(port.split("/")[0]) in (node.p2p_port, node.p2p_port + 1)
                self.assertEqual(bindings[0]["HostIp"], "0.0.0.0" if public else "127.0.0.1")
                self.assertNotEqual(port, "8551/tcp")

    def test_volume_reuse(self):
        client = sbs.parse_config(raw(execution={"kind": "geth", "image": "geth"})).clients[1]
        ours, foreign = {"Labels": {sbs.LABEL: "run"}}, {"Labels": None}
        self.assertTrue(sbs.volume_is_reusable(ours, client.execution))
        self.assertFalse(sbs.volume_is_reusable(foreign, client.execution))
        self.assertFalse(sbs.volume_is_reusable(ours, client))


class ArithmeticTest(unittest.TestCase):
    def test_percentile(self):
        self.assertIsNone(sbs.percentile([], 50))
        self.assertEqual(sbs.percentile([3], 95), 3)
        self.assertEqual(sbs.percentile([4, 1, 3, 2], 50), 2)
        self.assertEqual(sbs.percentile(range(1, 101), 95), 95)

    def test_cpu(self):
        self.assertAlmostEqual(sbs.cpu_percent((10, 1e9), (20, 6e9)), 50)
        self.assertIsNone(sbs.cpu_percent((10, 6e9), (20, 1e9)))
        self.assertIsNone(sbs.cpu_percent((10, 1), (10, 2)))

    def test_usage(self):
        first = {"time": 10, "cpu_ns": 0, "anon": 4, "received": 100, "sent": 0}
        last = {"time": 20, "cpu_ns": 1e10, "anon": 8, "received": 300, "sent": 10}
        self.assertEqual(sbs.usage([first, last]), {
            "cpu_percent": 100, "anon_median": 6, "anon_max": 8, "received_per_second": 20, "sent_per_second": 1,
        })

    def test_anon_memory(self):
        stats = {"memory_stats": {"usage": 900, "stats": {"anon": 100, "file": 800}}}
        self.assertEqual(sbs.anon_bytes(stats), 100)
        self.assertEqual(sbs.anon_bytes({"memory_stats": {"stats": {"rss": 5}}}), 5)
        self.assertIsNone(sbs.anon_bytes({"memory_stats": {}}))

    def test_whole_slots(self):
        # Slots 1 to 4 start at 1012, 1024, 1036 and 1048.
        self.assertEqual(sbs.whole_slots(CLOCK, 1012, 1048), range(1, 4))
        self.assertEqual(sbs.whole_slots(CLOCK, 1013, 1047), range(2, 3))
        self.assertEqual(len(sbs.whole_slots(CLOCK, 1013, 1020)), 0)

    def test_events(self):
        streams = {
            "a": [(1, 1013.0), (1, 1012.5), (2, 1026.0), (9, 1108.0)],  # announced twice, and one outside
            "b": [(2, 1025.0)],
            "refused": None,
        }
        events = sbs.compare_events(CLOCK, range(1, 4), streams)
        # Nobody announced slot 3, so nobody missed it.
        self.assertEqual(events["a"], {"median": 0.5, "p95": 2.0, "slots": 2, "missed": []})
        self.assertEqual(events["b"], {"median": 1.0, "p95": 1.0, "slots": 2, "missed": [1]})
        self.assertIsNone(events["refused"])
        self.assertIsNone(sbs.compare_events(CLOCK, range(1, 4), {"a": []})["a"])

    def test_sse(self):
        parser = sbs.SseParser()
        lines = [": keepalive\n", "\n", "event: head\r\n", 'data:{"slot":"1"}\r\n', "\r\n", "data: x\n", "\n"]
        self.assertEqual([e for line in lines if (e := parser.feed(line))], [("head", '{"slot":"1"}')])

    def test_synced(self):
        node = {"head_slot": 98, "is_syncing": False}
        self.assertTrue(sbs.is_synced(node, 100, 101))
        self.assertFalse(sbs.is_synced(node, 101, 101))  # behind the others
        self.assertFalse(sbs.is_synced(node, 98, 110))  # all behind the clock
        self.assertFalse(sbs.is_synced({**node, "is_syncing": True}, 98, 98))
        self.assertFalse(sbs.is_synced({"head_slot": None, "is_syncing": None}, 98, 98))


def result():
    container = {
        "kind": "ethlambda", "image": "ethlambda:main", "image_id": "sha256:1", "digests": ["ethlambda@sha256:2"],
        "entrypoint": ["ethlambda"], "args": ["beacon"], "env": {}, "cpu_percent": 48.04, "anon_median": 380 * 2**20,
        "anon_max": 400 * 2**20, "disk": 3 * 2**30, "received_per_second": 200 * 2**10,
        "sent_per_second": 50 * 2**10, "restarted": False,
    }
    client = {
        "version": "ethlambda|1", "beacon": container, "execution": None, "samples": 61, "synced_samples": 61,
        "peers_median": 100, "streams": {topic: {"connections": 1, "refused": None} for topic in sbs.EVENTS},
    }
    events = {"median": 1.234, "p95": 2.5, "slots": 50, "missed": [7]}
    return {
        "type": "measure", "name": "run", "network": "sepolia", "published_p2p": False, "begin": 1.8e9,
        "window_seconds": 600.0, "warmup_seconds": 300, "slots": [100, 150], "warnings": [],
        "host": {
            "cpu": "CPU", "cores": 8, "os": "Linux", "docker": "29", "docker_os": "Ubuntu", "docker_cores": 8,
            "docker_memory": 2**34, "docker_clock_offset": 0.01, "load_start": 1.0, "load_end": 1.2,
        },
        "events": {topic: {"main": events, "pr": None} for topic in sbs.EVENTS},
        "clients": {"main": client, "pr": copy.deepcopy(client)},
    }


class ReportTest(unittest.TestCase):
    def test_quiet_run_has_no_warnings(self):
        self.assertEqual(sbs.find_warnings(result()), [])

    def test_warnings(self):
        run = result()
        run["window_seconds"] = 60
        run["host"].update(load_end=9.0, docker_clock_offset=-0.5, docker_os="Docker Desktop")
        run["clients"]["pr"].update(peers_median=20, synced_samples=59)
        run["clients"]["pr"]["beacon"]["restarted"] = True
        run["clients"]["pr"]["streams"]["head"] = {"connections": 1, "refused": "400 no"}
        run["clients"]["main"]["streams"]["head"] = {"connections": 3, "refused": None}
        run["clients"]["main"]["execution"] = run["clients"]["main"]["beacon"]
        found = "\n".join(sbs.find_warnings(run))
        for text in (
            "Only main ran", "window was 60 s", "Peer counts differ", "not synced, or did not answer, in 2 of 61",
            "busy at the end", "virtual machine", "-0.50 s off", "stopped or restarted", "refused the `head`",
            "connected 3 times",
        ):
            self.assertIn(text, found)
        self.assertNotIn("busy at the start", found)

    def test_measure_report(self):
        text = sbs.render_report(result())
        self.assertIn("**No client had an execution client.**", text)
        self.assertIn("lighthouse, teku, lodestar, prysm", text)
        self.assertIn("| main | ethlambda\\|1 | 48.0% | 380 MiB | 400 MiB | 3.00 GiB | 200 KiB/s | 50 KiB/s | 100 | 61/61 |", text)
        self.assertIn("| main | 1.23 | 2.50 | 1/50 |", text)
        self.assertIn("| pr | n/a | n/a | n/a |", text)
        self.assertIn("sha256:2", text)

        run = result()
        run["clients"]["main"]["execution"] = run["clients"]["main"]["beacon"]
        text = sbs.render_report(run)
        self.assertNotIn("No client had", text)
        self.assertIn("Their execution clients", text)

    def test_sync_report(self):
        run = result()
        container = run["clients"]["main"]["beacon"]
        run.update(type="sync", reference="wall clock", clients={
            "main": {**container, "version": "v1", "seconds": 61.4, "api_seconds": 5.0, "cpu_seconds": 30.0,
                     "peers": 12, "execution": None, "error": None},
            "pr": {**container, "seconds": None, "execution": "geth", "error": "died\nlog line"},
        })
        text = sbs.render_report(run)
        self.assertIn("| main | v1 | none | 61 s | 5 s | 30 s | 12 | synced |", text)
        self.assertIn("| pr | n/a | geth | n/a | n/a | n/a | n/a | died |", text)


if __name__ == "__main__":
    unittest.main()
