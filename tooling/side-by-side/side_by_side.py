#!/usr/bin/env python3
"""Run several Beacon clients next to each other on one machine and compare them.

See README.md. Standard library only; needs Python 3.11 (tomllib) and Docker 25.
"""

import argparse
import hashlib
import http.client
import io
import json
import math
import os
import platform
import re
import secrets
import socket
import statistics
import subprocess
import sys
import tarfile
import threading
import time
import tomllib
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

LABEL = "io.lambdaclass.side-by-side"  # its value is the run's name
ROLE_LABEL = f"{LABEL}.role"
API_PORT = 5052  # inside every beacon container; the host port is Docker's pick
ENGINE_PORT = 8551
DATA_DIR = "/data"
JWT_PATH = "/side-by-side/jwt.hex"
EVENTS = ("block", "head", "execution_payload_available")
HEAD_TOLERANCE = 2  # slots behind the best client that still count as synced
WALL_TOLERANCE = 8  # slots behind the clock, wider since slots can be empty


class Error(Exception):
    """An expected failure, printed without a traceback."""


# --- Client templates -------------------------------------------------------
# Placeholders are filled by `render`. `engine` is appended when the client has
# an execution client. `no_engine` is appended when it has none; None means the
# client cannot follow a chain that way, for the reason in `why`.

BEACON_KINDS = {
    "ethlambda": {
        "args": [
            "beacon", "--network", "{network}", "--data-dir", "{data_dir}",
            "--checkpoint-sync-url", "{checkpoint_sync_url}",
            "--http-address", "0.0.0.0", "--api-port", "{api_port}",
            "--discovery.port", "{p2p_port}", "--gossipsub-port", "{quic_port}",
        ],
        "engine": ["--execution-endpoint", "{engine_url}", "--execution-jwt-secret", "{jwt}"],
        "no_engine": [],
    },
    "lighthouse": {
        "args": [
            "lighthouse", "bn", "--network", "{network}", "--datadir", "{data_dir}",
            "--checkpoint-sync-url", "{checkpoint_sync_url}",
            "--http", "--http-address", "0.0.0.0", "--http-port", "{api_port}",
            "--port", "{p2p_port}", "--quic-port", "{quic_port}",
        ],
        "engine": ["--execution-endpoint", "{engine_url}", "--execution-jwt", "{jwt}"],
        "no_engine": None,
        "why": "it refuses to start without --execution-endpoint",
    },
    "teku": {
        "args": [
            "--network={network}", "--data-base-path={data_dir}",
            "--checkpoint-sync-url={checkpoint_sync_url}",
            "--rest-api-enabled=true", "--rest-api-interface=0.0.0.0",
            "--rest-api-port={api_port}", "--rest-api-host-allowlist=*",
            "--p2p-port={p2p_port}", "--p2p-quic-port={quic_port}",
        ],
        "engine": ["--ee-endpoint={engine_url}", "--ee-jwt-secret-file={jwt}"],
        "no_engine": None,
        "why": "it refuses to start without --ee-endpoint",
    },
    "nimbus": {
        # Checkpoint sync is a separate subcommand that exits when done, so the
        # container runs it first, unless the volume already holds a database.
        # The release image keeps the binary in /home/user, off PATH.
        "entrypoint": [
            "sh", "-c",
            "PATH=/home/user:$PATH; [ -d {data_dir}/db ] || nimbus_beacon_node trustedNodeSync"
            " --network={network} --data-dir={data_dir}"
            " --trusted-node-url={checkpoint_sync_url} --backfill=false"
            ' && exec nimbus_beacon_node "$@"',
            "nimbus",
        ],
        "args": [
            "--network={network}", "--data-dir={data_dir}", "--non-interactive",
            "--status-bar=false", "--rest=true", "--rest-address=0.0.0.0",
            "--rest-port={api_port}", "--tcp-port={p2p_port}", "--udp-port={p2p_port}",
            "--quic-port={quic_port}",
        ],
        "engine": ["--el={engine_url}", "--jwt-secret={jwt}"],
        "no_engine": ["--no-el"],
    },
    "lodestar": {
        "args": [
            "beacon", "--network", "{network}", "--dataDir", "{data_dir}",
            "--checkpointSyncUrl", "{checkpoint_sync_url}",
            "--rest", "--rest.address", "0.0.0.0", "--rest.port", "{api_port}",
            "--port", "{p2p_port}", "--quicPort", "{quic_port}",
        ],
        "engine": ["--execution.urls", "{engine_url}", "--jwtSecret", "{jwt}"],
        "no_engine": None,
        "why": "it starts, but does not import blocks without one",
    },
    "prysm": {
        "args": [
            "--accept-terms-of-use", "--{network}", "--datadir={data_dir}",
            "--checkpoint-sync-url={checkpoint_sync_url}",
            "--genesis-beacon-api-url={checkpoint_sync_url}",
            "--http-host=0.0.0.0", "--http-port={api_port}",
            "--p2p-tcp-port={p2p_port}", "--p2p-udp-port={p2p_port}",
            "--p2p-quic-port={quic_port}",
        ],
        "engine": ["--execution-endpoint={engine_url}", "--jwt-secret={jwt}"],
        "no_engine": None,
        "why": "it starts, but does not import gloas payloads without one",
    },
    "grandine": {
        "args": [
            "--network", "{network}", "--data-dir", "{data_dir}",
            "--checkpoint-sync-url", "{checkpoint_sync_url}",
            "--http-address", "0.0.0.0", "--http-port", "{api_port}",
            "--libp2p-port", "{p2p_port}", "--discovery-port", "{p2p_port}",
            "--quic-port", "{quic_port}",
        ],
        "engine": ["--execution-endpoint", "{engine_url}", "--jwt-secret", "{jwt}"],
        "no_engine": [],
    },
    # Anything else: the config supplies `args` (and `engine_args`).
    "custom": {"no_engine": []},
}

EXECUTION_KINDS = {
    "geth": {
        "args": [
            "--{network}", "--datadir={data_dir}", "--port={p2p_port}",
            "--discovery.port={p2p_port}", "--authrpc.addr=0.0.0.0",
            "--authrpc.port={engine_port}", "--authrpc.vhosts=*",
            "--authrpc.jwtsecret={jwt}",
        ],
    },
    "ethrex": {
        "args": [
            "--network", "{network}", "--datadir", "{data_dir}",
            "--p2p.port", "{p2p_port}", "--discovery.port", "{p2p_port}",
            "--authrpc.addr", "0.0.0.0", "--authrpc.port", "{engine_port}",
            "--authrpc.jwtsecret", "{jwt}",
        ],
    },
    "custom": {},
}

# Written by hand in `args`, these could point two beacon nodes at one engine.
ENGINE_FLAGS = (
    "--execution-endpoint", "--ee-endpoint", "--el", "--web3-url",
    "--execution.urls", "--eth1-rpc-urls",
)


# --- Configuration ----------------------------------------------------------


@dataclass
class Node:
    """One container to run: a beacon client or its execution client."""

    name: str
    kind: str
    image: str
    role: str
    container: str
    p2p_port: int
    args: list
    entrypoint: list | None = None
    env: dict = field(default_factory=dict)
    user: str = "0:0"
    execution: "Node | None" = None


@dataclass
class Config:
    name: str
    network: str
    checkpoint_sync_url: str
    reference_url: str | None
    publish_p2p: bool
    clients: list

    @property
    def docker_network(self):
        return f"side-by-side-{self.name}"

    def nodes(self):
        """Every container, each execution client before its beacon node."""
        for client in self.clients:
            if client.execution:
                yield client.execution
            yield client


def render(args, values):
    # Not str.format: an argument may hold literal braces.
    out = []
    for arg in args:
        for key, value in values.items():
            arg = arg.replace("{" + key + "}", str(value))
        out.append(arg)
    return out


def check_keys(table, allowed, where):
    if unknown := set(table) - set(allowed):
        raise Error(f"{where}: unknown keys {', '.join(sorted(unknown))}")


def check_type(table, key, kind, where, default=None, required=False):
    value = table.get(key, default)
    if value is None and not required:
        return None
    if type(value) is not kind or (kind is str and not value):
        raise Error(f"{where}: `{key}` must be a {'non-empty ' if kind is str else ''}{kind.__name__}")
    if kind is list and not all(isinstance(item, str) for item in value):
        raise Error(f"{where}: `{key}` must hold strings only")
    return value


NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,18}[a-z0-9])?")
NODE_KEYS = ("kind", "image", "args", "extra_args", "entrypoint", "env", "user")


def parse_node(table, name, role, container, kinds, p2p_port, values):
    where = f"{role} client `{name}`"
    kind = check_type(table, "kind", str, where, required=True)
    if kind not in kinds:
        raise Error(f"{where}: unknown kind `{kind}`, expected one of {', '.join(kinds)}")
    template = kinds[kind]
    args = check_type(table, "args", list, where, template.get("args"))
    if args is None:
        raise Error(f"{where}: kind `{kind}` needs `args`")
    env = check_type(table, "env", dict, where, {})
    return Node(
        name=name,
        kind=kind,
        image=check_type(table, "image", str, where, required=True),
        role=role,
        container=container,
        p2p_port=p2p_port,
        args=render(args + check_type(table, "extra_args", list, where, []), values),
        entrypoint=(
            render(entrypoint, values)
            if (entrypoint := check_type(table, "entrypoint", list, where, template.get("entrypoint")))
            else None
        ),
        env={key: str(value) for key, value in env.items()},
        # Root, whatever the image's own user, so that it can write to its volume.
        user=check_type(table, "user", str, where, "0:0"),
    )


def parse_config(raw):
    top = "config"
    check_keys(
        raw,
        ("name", "network", "checkpoint_sync_url", "reference_url", "publish_p2p",
         "p2p_port_base", "client"),
        top,
    )
    run = check_type(raw, "name", str, top, required=True)
    if not NAME.fullmatch(run):
        raise Error("config: `name` must be 1 to 20 of a-z, 0-9 and inner dashes")
    network = check_type(raw, "network", str, top, required=True)
    checkpoint = check_type(raw, "checkpoint_sync_url", str, top, required=True).rstrip("/")
    base = check_type(raw, "p2p_port_base", int, top, 19000)
    tables = raw.get("client")
    if not isinstance(tables, list) or not tables:
        raise Error("config: needs at least one [[client]]")
    if not 10000 <= base <= 65000 - 10 * len(tables):
        raise Error("config: `p2p_port_base` must leave ten ports per client between 10000 and 65000")

    clients, seen = [], set()
    for index, table in enumerate(tables):
        check_keys(table, (*NODE_KEYS, "name", "engine_args", "execution"), f"client {index + 1}")
        name = check_type(table, "name", str, f"client {index + 1}", required=True)
        where = f"beacon client `{name}`"
        # `-el` is the execution client's suffix.
        if not NAME.fullmatch(name) or name.endswith("-el"):
            raise Error(f"{where}: a name is 1 to 20 of a-z, 0-9 and inner dashes, not ending in -el")
        if name in seen:
            raise Error(f"{where}: name used twice")
        seen.add(name)

        container = f"side-by-side-{run}-{name}"
        port = base + 10 * index
        values = {
            "network": network,
            "checkpoint_sync_url": checkpoint,
            "data_dir": DATA_DIR,
            "api_port": API_PORT,
            "p2p_port": port,
            "quic_port": port + 1,
            "engine_url": f"http://{container}-el:{ENGINE_PORT}",
            "jwt": JWT_PATH,
        }
        kind = table.get("kind")
        client = parse_node(table, name, "beacon", container, BEACON_KINDS, port, values)
        for arg in table.get("args", []) + table.get("extra_args", []):
            if arg.split("=")[0] in ENGINE_FLAGS and "{engine_url}" not in arg:
                raise Error(
                    f"{where}: declare its execution client in [client.execution] instead of"
                    f" passing {arg.split('=')[0]}; two beacon nodes on one engine would fight"
                    " over its fork choice"
                )

        template = BEACON_KINDS[kind]
        execution = check_type(table, "execution", dict, where)
        engine_args = check_type(table, "engine_args", list, where, template.get("engine"))
        if execution is not None:
            check_keys(execution, NODE_KEYS, f"{where} execution")
            client.execution = parse_node(
                execution, name, "execution", f"{container}-el", EXECUTION_KINDS, port + 2,
                {**values, "p2p_port": port + 2, "engine_port": ENGINE_PORT},
            )
            client.args += render(engine_args or [], values)
            if not any(values["engine_url"] in arg for arg in client.args):
                raise Error(f"{where}: has an execution client, but no argument uses {{engine_url}}")
        elif template["no_engine"] is None:
            raise Error(f"{where}: {kind} needs a [client.execution]: {template['why']}")
        else:
            client.args += template["no_engine"]
        clients.append(client)

    reference = check_type(raw, "reference_url", str, top)
    return Config(
        name=run,
        network=network,
        checkpoint_sync_url=checkpoint,
        reference_url=reference.rstrip("/") if reference else None,
        publish_p2p=check_type(raw, "publish_p2p", bool, top, False),
        clients=clients,
    )


def load_config(path):
    try:
        return parse_config(tomllib.loads(Path(path).read_text()))
    except (OSError, tomllib.TOMLDecodeError) as err:
        raise Error(f"{path}: {err}") from err


# --- Docker Engine API ------------------------------------------------------


def docker_socket(env, config_dir):
    """The socket the docker CLI would use: DOCKER_HOST, then the context."""
    host = env.get("DOCKER_HOST")
    if not host:
        try:
            config = json.loads((config_dir / "config.json").read_text())
        except FileNotFoundError:
            config = {}
        context = env.get("DOCKER_CONTEXT") or config.get("currentContext") or "default"
        if context == "default":
            host = "unix:///var/run/docker.sock"
        else:
            digest = hashlib.sha256(context.encode()).hexdigest()
            meta = config_dir / "contexts" / "meta" / digest / "meta.json"
            try:
                host = json.loads(meta.read_text())["Endpoints"]["docker"]["Host"]
            except (FileNotFoundError, KeyError) as err:
                raise Error(f"docker context `{context}` not found") from err
    if not host.startswith("unix://"):
        # The API ports, the clock and the CPU model are all this machine's.
        raise Error(f"needs a local Docker daemon on a unix socket, not {host}")
    return host.removeprefix("unix://")


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("docker", timeout=timeout)
        self.socket_path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


class Docker:
    # The oldest version current daemons still speak (Docker 25 on). Pinned
    # because 1.52 reshaped the /system/df answer.
    VERSION = "v1.44"

    def __init__(self, socket_path):
        self.socket_path = socket_path

    @classmethod
    def from_env(cls):
        config_dir = os.environ.get("DOCKER_CONFIG") or Path.home() / ".docker"
        return cls(docker_socket(os.environ, Path(config_dir)))

    def call(self, method, path, body=None, *, query=None, timeout=60, allow=()):
        """The decoded answer, or None for a status in `allow`."""
        url = f"/{self.VERSION}{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query)
        headers = {"Content-Type": "application/x-tar"}
        if not isinstance(body, bytes):
            body = json.dumps(body) if body is not None else None
            headers = {"Content-Type": "application/json"}
        conn = UnixConnection(self.socket_path, timeout)
        try:
            conn.request(method, url, body, headers)
            response = conn.getresponse()
            data = response.read()
        except (OSError, http.client.HTTPException) as err:
            raise Error(f"docker {method} {path}: {err}") from err
        finally:
            conn.close()
        if response.status in allow:
            return None
        if response.status >= 400:
            raise Error(f"docker {method} {path}: {response.status} {data.decode(errors='replace').strip()}")
        if "json" not in response.getheader("Content-Type", "") or not data:
            return data
        try:
            return json.loads(data)
        except json.JSONDecodeError:
            return data  # a stream of objects, as from an image pull

    def image(self, ref):
        return self.call("GET", f"/images/{urllib.parse.quote(ref)}/json", allow=(404,))

    def ensure_image(self, ref):
        if self.image(ref):
            return
        print(f"pulling {ref}", flush=True)
        # Without a tag the endpoint pulls every tag there is.
        full = ref if "@" in ref or ":" in ref.rsplit("/", 1)[-1] else f"{ref}:latest"
        answer = self.call("POST", "/images/create", query={"fromImage": full}, timeout=3600)
        if not self.image(ref):
            lines = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
            raise Error(f"pulling {ref} failed: {lines.decode().strip().splitlines()[-1]}")

    def containers(self, run):
        return self.call("GET", "/containers/json", query={"all": "true", "filters": label_filter(run)})

    def inspect(self, container):
        return self.call("GET", f"/containers/{container}/json", allow=(404,))

    def stats(self, container):
        return self.call(
            "GET", f"/containers/{container}/stats", query={"stream": "false", "one-shot": "true"}
        )

    def logs(self, container, lines=15):
        data = self.call(
            "GET", f"/containers/{container}/logs",
            query={"stdout": "true", "stderr": "true", "tail": str(lines)},
        )
        text = data if isinstance(data, bytes) else b""
        # Each frame of the multiplexed stream starts with an 8-byte header.
        return re.sub(rb"[\x00-\x02]\x00\x00\x00.{4}", b"", text, flags=re.S).decode(errors="replace")


def label_filter(run):
    return json.dumps({"label": [f"{LABEL}={run}"]})


# --- Starting and removing containers ---------------------------------------


def volume_is_reusable(volume, node):
    """Whether an existing volume may be mounted, given its inspected form."""
    labels = volume.get("Labels") or {}
    return node.role == "execution" and labels.get(LABEL) is not None


def prepare(docker, cfg):
    """Check nothing is in the way, pull the images and create the network."""
    if docker.containers(cfg.name):
        raise Error(f"run `{cfg.name}` already has containers; run `stop` first")
    for node in cfg.nodes():
        volume = docker.call("GET", f"/volumes/{node.container}", allow=(404,))
        if volume and not volume_is_reusable(volume, node):
            raise Error(
                f"volume {node.container} already exists; a beacon client starts from an empty one,"
                " and only volumes this tool labelled are reused. Run `stop`, or remove it yourself"
            )
    for node in cfg.nodes():
        docker.ensure_image(node.image)
    if not docker.call("GET", "/networks", query={"filters": label_filter(cfg.name)}):
        docker.call("POST", "/networks/create", {"Name": cfg.docker_network, "Labels": {LABEL: cfg.name}})


def container_spec(cfg, node):
    labels = {LABEL: cfg.name, ROLE_LABEL: node.role}
    ports = {f"{API_PORT}/tcp": [{"HostIp": "127.0.0.1", "HostPort": ""}]} if node.role == "beacon" else {}
    if cfg.publish_p2p:
        p2p = [node.p2p_port] + ([node.p2p_port + 1] if node.role == "beacon" else [])
        for port in p2p:
            for proto in ("tcp", "udp"):
                ports[f"{port}/{proto}"] = [{"HostIp": "0.0.0.0", "HostPort": str(port)}]
    spec = {
        "Image": node.image,
        "Cmd": node.args,
        "Env": [f"{key}={value}" for key, value in node.env.items()],
        "User": node.user,
        "Labels": labels,
        "ExposedPorts": {port: {} for port in ports},
        "HostConfig": {
            "NetworkMode": cfg.docker_network,
            "PortBindings": ports,
            "Mounts": [{
                "Type": "volume", "Source": node.container, "Target": DATA_DIR,
                "VolumeOptions": {"Labels": labels},
            }],
        },
    }
    if node.entrypoint:
        spec["Entrypoint"] = node.entrypoint
    return spec


def jwt_archive(secret):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        info = tarfile.TarInfo(JWT_PATH.lstrip("/"))
        info.size, info.mode = len(secret), 0o644
        tar.addfile(info, io.BytesIO(secret))
    return out.getvalue()


def create(docker, cfg, client):
    """Create a client's containers and start its execution client."""
    jwt = jwt_archive(secrets.token_hex(32).encode())
    for node in filter(None, (client.execution, client)):
        docker.call("POST", "/containers/create", container_spec(cfg, node), query={"name": node.container})
        if client.execution:
            docker.call("PUT", f"/containers/{node.container}/archive", jwt, query={"path": "/"})
    if client.execution:
        docker.call("POST", f"/containers/{client.execution.container}/start")


def remove(docker, run, keep_execution_data):
    """Remove what carries the run's label, and nothing else."""
    for container in docker.containers(run):
        if keep_execution_data and container["Labels"].get(ROLE_LABEL) == "execution":
            # Its data outlives it, so let it close its database.
            docker.call("POST", f"/containers/{container['Id']}/stop", query={"t": 120}, timeout=180, allow=(304,))
        docker.call("DELETE", f"/containers/{container['Id']}", query={"force": "true", "v": "true"}, timeout=180)
    volumes = docker.call("GET", "/volumes", query={"filters": label_filter(run)})["Volumes"] or []
    for volume in volumes:
        if keep_execution_data and volume["Labels"].get(ROLE_LABEL) == "execution":
            print(f"kept volume {volume['Name']}")
            continue
        docker.call("DELETE", f"/volumes/{volume['Name']}", timeout=180)
    for network in docker.call("GET", "/networks", query={"filters": label_filter(run)}):
        docker.call("DELETE", f"/networks/{network['Id']}")


# --- Beacon API -------------------------------------------------------------


def get_json(base, path, timeout=5):
    """The `data` of a Beacon API answer, or None if it cannot be had now."""
    # Some checkpoint providers turn urllib's default user agent away.
    request = urllib.request.Request(base + path, headers={"User-Agent": "side-by-side"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)["data"]
    except (OSError, ValueError, KeyError, http.client.HTTPException):
        return None


def api_url(docker, client):
    info = docker.inspect(client.container)
    if not info or not info["State"]["Running"]:
        tail = docker.logs(client.container) if info else "no such container"
        raise Error(f"{client.name} is not running:\n{tail}")
    port = info["NetworkSettings"]["Ports"][f"{API_PORT}/tcp"][0]["HostPort"]
    return f"http://127.0.0.1:{port}"


@dataclass
class Clock:
    genesis: int
    seconds_per_slot: float

    def start_of(self, slot):
        return self.genesis + slot * self.seconds_per_slot

    def slot_at(self, when):
        return int((when - self.genesis) // self.seconds_per_slot)


def chain_clock(bases):
    """The network's clock from the first server to answer, or None for now."""
    for base in bases:
        genesis, spec = (get_json(base, f"/eth/v1/{path}") for path in ("beacon/genesis", "config/spec"))
        if genesis and spec:
            millis = spec.get("SLOT_DURATION_MS") or int(spec["SECONDS_PER_SLOT"]) * 1000
            return Clock(int(genesis["genesis_time"]), int(millis) / 1000)
    return None


def read_node(base):
    syncing = get_json(base, "/eth/v1/node/syncing") or {}
    peers = get_json(base, "/eth/v1/node/peer_count") or {}
    return {
        "head_slot": int(syncing["head_slot"]) if "head_slot" in syncing else None,
        "is_syncing": syncing.get("is_syncing"),
        "is_optimistic": syncing.get("is_optimistic"),
        "peers": int(peers["connected"]) if "connected" in peers else None,
    }


class SseParser:
    """Server-Sent Events, one line at a time."""

    def __init__(self):
        self.event, self.data = None, []

    def feed(self, line):
        """`(event, data)` when the blank line closing an event arrives."""
        line = line.rstrip("\r\n")
        if not line:
            done = (self.event, "\n".join(self.data)) if self.event and self.data else None
            self.event, self.data = None, []
            return done
        name, _, value = line.partition(":")
        value = value.removeprefix(" ")
        if name == "event":
            self.event = value
        elif name == "data":
            self.data.append(value)
        return None


class EventStream(threading.Thread):
    """Records when one client announced each slot, by this host's clock.

    One thread per topic, so that a client refusing a topic keeps the others.
    """

    def __init__(self, base, topic):
        super().__init__(daemon=True)
        self.address = base.removeprefix("http://")
        self.topic = topic
        self.arrivals = []  # (slot, unix time)
        self.connections = 0
        self.refused = None

    def run(self):
        while self.refused is None:
            try:
                self.follow()
            except (OSError, ValueError, KeyError, http.client.HTTPException):
                pass
            time.sleep(1)

    def follow(self):
        # No timeout: a topic may stay silent for as long as it likes.
        conn = http.client.HTTPConnection(self.address)
        conn.request("GET", f"/eth/v1/events?topics={self.topic}", headers={"Accept": "text/event-stream"})
        response = conn.getresponse()
        if response.status != 200:
            if 400 <= response.status < 500:
                self.refused = f"{response.status} {response.read(200).decode(errors='replace')}"
            return
        self.connections += 1
        parser = SseParser()
        while line := response.readline():
            event = parser.feed(line.decode())
            if event and event[0] == self.topic:
                self.arrivals.append((int(json.loads(event[1])["slot"]), time.time()))


# --- Arithmetic (no I/O) ----------------------------------------------------


def percentile(values, percent):
    """Nearest rank, so always a value that was observed."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(percent / 100 * len(ordered)) - 1)]


def cpu_percent(first, last):
    """Percent of one core between two `(seconds, cpu nanoseconds)` samples."""
    elapsed, used = last[0] - first[0], last[1] - first[1]
    # The counter restarts with the container.
    if elapsed <= 0 or used < 0:
        return None
    return used / 1e9 / elapsed * 100


def anon_bytes(stats):
    """Memory the process holds, without the page cache (cgroup v2, then v1)."""
    memory = stats.get("memory_stats", {}).get("stats", {})
    return next((memory[key] for key in ("anon", "total_rss", "rss") if key in memory), None)


def whole_slots(clock, begin, end):
    """The slots that both start and end inside the window."""
    first = math.ceil((begin - clock.genesis) / clock.seconds_per_slot)
    return range(first, max(first, clock.slot_at(end)))


def lateness(clock, slots, arrivals):
    """Seconds after its slot's start that each slot was first announced."""
    first = {}
    for slot, when in arrivals:
        if slot in slots:
            first[slot] = min(when, first.get(slot, when))
    return {slot: when - clock.start_of(slot) for slot, when in sorted(first.items())}


def compare_events(clock, slots, streams):
    """Per client, one event's lateness and the slots only others announced.

    `streams` maps a client to its arrivals, or to None if it refused the topic.
    """
    late = {name: None if seen is None else lateness(clock, slots, seen) for name, seen in streams.items()}
    anyone = set().union(*(seen or {} for seen in late.values()))
    return {
        name: None if seen is None or not anyone else {
            "median": percentile(list(seen.values()), 50),
            "p95": percentile(list(seen.values()), 95),
            "slots": len(anyone),
            "missed": sorted(anyone - seen.keys()),
        }
        for name, seen in late.items()
    }


def is_synced(node, best, wall_slot):
    head = node["head_slot"]
    return (
        node["is_syncing"] is False
        and head is not None
        and head >= best - HEAD_TOLERANCE
        and head >= wall_slot - WALL_TOLERANCE
    )


def best_head(nodes):
    return max((node["head_slot"] or 0 for node in nodes), default=0)


def usage(samples):
    """What one container used, from its `sample_container` samples."""
    memory = [sample["anon"] for sample in samples if sample["anon"] is not None]
    elapsed = samples[-1]["time"] - samples[0]["time"]
    return {
        "cpu_percent": cpu_percent(*((s["time"], s["cpu_ns"]) for s in (samples[0], samples[-1]))),
        "anon_median": statistics.median(memory) if memory else None,
        "anon_max": max(memory, default=None),
        # Beacon API polls and Engine API calls are in here too, but are small
        # next to a client that is still downloading history.
        "received_per_second": max(0, samples[-1]["received"] - samples[0]["received"]) / elapsed,
        "sent_per_second": max(0, samples[-1]["sent"] - samples[0]["sent"]) / elapsed,
    }


def find_warnings(result):
    """What a reader should know before trusting the numbers."""
    clients, host = result["clients"], result["host"]
    found = []
    engines = [name for name, client in clients.items() if client["execution"]]
    if engines and len(engines) < len(clients):
        found.append(f"Only {', '.join(engines)} ran with an execution client, so the clients did different work.")
    if result["window_seconds"] < 600:
        found.append(
            f"The window was {result['window_seconds']:.0f} s. Under ten minutes says little: clients do work"
            " once per epoch, and still backfill or look for peers just after starting."
        )
    peers = {name: client["peers_median"] for name, client in clients.items()}
    known = [count for count in peers.values() if count is not None]
    if len(known) < len(peers) or (known and max(known) > 1.5 * min(known)):
        listed = ", ".join(f"{name} {'unknown' if count is None else f'{count:.0f}'}" for name, count in peers.items())
        found.append(f"Peer counts differ a lot ({listed}), and with them the traffic each client handled.")
    for name, client in clients.items():
        synced, total = client["synced_samples"], client["samples"]
        if synced < total:
            found.append(f"{name} was not synced, or did not answer, in {total - synced} of {total} samples.")
        for role in ("beacon", "execution"):
            if client[role] and client[role]["restarted"]:
                found.append(f"The {role} container of {name} stopped or restarted during the window.")
        for topic, stream in client["streams"].items():
            if stream["refused"]:
                found.append(f"{name} refused the `{topic}` event stream: {stream['refused']}")
            elif stream["connections"] != 1:
                found.append(f"{name}'s `{topic}` event stream connected {stream['connections']} times; slots may be missing.")
    own = sum(client[role]["cpu_percent"] or 0 for client in clients.values() for role in ("beacon", "execution") if client[role])
    for when in ("start", "end"):
        load = host[f"load_{when}"]
        if load - own / 100 > 0.25 * host["cores"]:
            found.append(
                f"The machine was busy at the {when}: load average {load:.1f} on {host['cores']} cores,"
                f" of which the clients used {own / 100:.1f}."
            )
    if host["docker_cores"] < host["cores"] or "Docker Desktop" in host["docker_os"]:
        found.append(f"Docker ran in a virtual machine ({host['docker_os']}, {host['docker_cores']} cores), not on the host.")
    if abs(host["docker_clock_offset"]) > 0.25:
        found.append(
            f"The clients' clock was {host['docker_clock_offset']:+.2f} s off this host's, which times the events."
            " Lateness is off by a constant; differences between clients are not."
        )
    return found


# --- Measuring --------------------------------------------------------------


def cpu_model():
    try:
        if platform.system() == "Darwin":
            return subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                return line.partition(":")[2].strip()
    except (OSError, subprocess.CalledProcessError):
        pass
    return platform.processor() or platform.machine()


def host_info(docker):
    before = time.time()
    info = docker.call("GET", "/info")
    middle = (before + time.time()) / 2
    # Nanoseconds are more than fromisoformat takes.
    daemon = datetime.fromisoformat(re.sub(r"(\.\d{1,6})\d*", r"\1", info["SystemTime"]))
    return {
        "cpu": cpu_model(),
        "cores": os.cpu_count(),
        "os": platform.platform(),
        "docker": info["ServerVersion"],
        "docker_os": info["OperatingSystem"],
        "docker_cores": info["NCPU"],
        "docker_memory": info["MemTotal"],
        "docker_clock_offset": daemon.timestamp() - middle,
    }


def describe(docker, node):
    """What really ran, read back from Docker rather than from the config."""
    info = docker.inspect(node.container)
    image = docker.call("GET", f"/images/{info['Image']}/json", allow=(404,)) or {}
    return {
        "kind": node.kind,
        "image": info["Config"]["Image"],
        "image_id": info["Image"],
        "digests": image.get("RepoDigests") or [],
        "entrypoint": info["Config"]["Entrypoint"],
        "args": info["Config"]["Cmd"],
        "env": node.env,
        "container_id": info["Id"],
        "started_at": info["State"]["StartedAt"],
    }


def sample_container(docker, container):
    before = time.monotonic()
    stats = docker.stats(container)
    interfaces = (stats.get("networks") or {}).values()
    return {
        "time": (before + time.monotonic()) / 2,
        "cpu_ns": stats["cpu_stats"]["cpu_usage"]["total_usage"],
        "anon": anon_bytes(stats),
        "received": sum(interface["rx_bytes"] for interface in interfaces),
        "sent": sum(interface["tx_bytes"] for interface in interfaces),
    }


def volume_sizes(docker, nodes):
    # Docker has no size for a single volume, so this walks all of them. That is
    # why it runs only after the window.
    report = docker.call("GET", "/system/df", query={"type": "volume"}, timeout=1800)
    sizes = {volume["Name"]: (volume.get("UsageData") or {}).get("Size", -1) for volume in report["Volumes"] or []}
    return {node.container: size for node in nodes if (size := sizes.get(node.container, -1)) >= 0}


def wait_synced(docker, cfg, bases, timeout):
    """Return the network's clock once every client is at its head."""
    deadline = time.monotonic() + timeout
    clock = None
    while True:
        nodes = {name: read_node(base) for name, base in bases.items()}
        clock = clock or chain_clock([*bases.values(), cfg.checkpoint_sync_url])
        best, wall = best_head(nodes.values()), clock.slot_at(time.time()) if clock else math.inf
        behind = [name for name, node in nodes.items() if not is_synced(node, best, wall)]
        if not behind:
            return clock
        if time.monotonic() > deadline:
            raise Error(f"not synced after {timeout} s: {', '.join(behind)}")
        for client in cfg.clients:
            api_url(docker, client)  # fails with the log of a client that died
        heads = ", ".join(f"{name} at {nodes[name]['head_slot'] or '?'}" for name in behind)
        print(f"waiting for sync to slot {wall if clock else '?'}: {heads}", flush=True)
        time.sleep(10)


def measure(docker, cfg, args):
    bases = {client.name: api_url(docker, client) for client in cfg.clients}
    clock = wait_synced(docker, cfg, bases, args.sync_timeout)
    if args.warmup:
        print(f"all synced, warming up for {args.warmup} s", flush=True)
        time.sleep(args.warmup)

    nodes = list(cfg.nodes())
    about = {node.container: describe(docker, node) for node in nodes}
    versions = {name: (get_json(base, "/eth/v1/node/version") or {}).get("version") for name, base in bases.items()}
    host = host_info(docker)
    streams = {(name, topic): EventStream(base, topic) for name, base in bases.items() for topic in EVENTS}
    for stream in streams.values():
        stream.start()
    time.sleep(3)  # let them connect before the window opens

    containers = {node.container: [] for node in nodes}
    polls = {name: [] for name in bases}
    print(f"measuring for {args.seconds} s", flush=True)
    host["load_start"] = os.getloadavg()[0]
    begin, begin_mono = time.time(), time.monotonic()
    ticks = [*range(0, args.seconds, args.interval), args.seconds]
    with ThreadPoolExecutor(len(nodes) + len(bases)) as pool:
        for tick in ticks:
            time.sleep(max(0, begin_mono + tick - time.monotonic()))
            wall = clock.slot_at(time.time())
            # At once for everybody, so that all share one window.
            taken = [pool.submit(sample_container, docker, container) for container in containers]
            read = [pool.submit(read_node, base) for base in bases.values()]
            for samples, future in zip(containers.values(), taken):
                samples.append(future.result())
            for samples, future in zip(polls.values(), read):
                samples.append({"wall_slot": wall, **future.result()})
    end = time.time()
    host["load_end"] = os.getloadavg()[0]

    arrivals = {key: [event for event in list(stream.arrivals) if event[1] <= end] for key, stream in streams.items()}
    print("reading disk use", flush=True)
    sizes = volume_sizes(docker, nodes)

    def container_result(node):
        now = docker.inspect(node.container)
        entry = about[node.container]
        restarted = not now or not now["State"]["Running"] or now["State"]["StartedAt"] != entry["started_at"]
        samples = containers[node.container]
        return {**entry, **usage(samples), "disk": sizes.get(node.container), "restarted": restarted, "raw": samples}

    synced = {name: 0 for name in bases}
    for tick in range(len(ticks)):
        best = best_head([samples[tick] for samples in polls.values()])
        for name, samples in polls.items():
            synced[name] += is_synced(samples[tick], best, samples[tick]["wall_slot"])
    slots = whole_slots(clock, begin, end)
    result = {
        "type": "measure",
        "name": cfg.name,
        "network": cfg.network,
        "published_p2p": cfg.publish_p2p,
        "begin": begin,
        "window_seconds": end - begin,
        "warmup_seconds": args.warmup,
        "slots": [slots.start, slots.stop],
        "host": host,
        "events": {
            topic: compare_events(clock, slots, {
                name: None if streams[name, topic].refused else arrivals[name, topic] for name in bases
            })
            for topic in EVENTS
        },
        "clients": {
            client.name: {
                "version": versions[client.name],
                "beacon": container_result(client),
                "execution": container_result(client.execution) if client.execution else None,
                "samples": len(ticks),
                "synced_samples": synced[client.name],
                "peers_median": (
                    statistics.median(peers)
                    if (peers := [s["peers"] for s in polls[client.name] if s["peers"] is not None])
                    else None
                ),
                "streams": {
                    topic: {
                        "connections": streams[client.name, topic].connections,
                        "refused": streams[client.name, topic].refused,
                        "arrivals": arrivals[client.name, topic],
                    }
                    for topic in EVENTS
                },
                "raw": polls[client.name],
            }
            for client in cfg.clients
        },
    }
    result["warnings"] = find_warnings(result)
    return result


def sync_one(docker, cfg, client, timeout):
    """Time one client from container start until its head is the network's."""
    create(docker, cfg, client)
    begin = time.monotonic()
    docker.call("POST", f"/containers/{client.container}/start")
    about = describe(docker, client)
    clock, api_after = None, None
    while (elapsed := time.monotonic() - begin) < timeout:
        try:
            base = api_url(docker, client)
        except Error as err:
            return {**about, "seconds": None, "error": str(err)}
        node = read_node(base)
        if node["head_slot"] is not None:
            api_after = api_after or elapsed
            clock = clock or chain_clock([base, cfg.checkpoint_sync_url])
            if not clock:
                target = None
            elif cfg.reference_url:
                answer = get_json(cfg.reference_url, "/eth/v1/node/syncing")
                target = int(answer["head_slot"]) if answer else None
            else:
                target = clock.slot_at(time.time())
            # The slot under way may have no block yet, or none at all.
            if target is not None and node["head_slot"] >= target - 1:
                return {
                    **about,
                    "version": (get_json(base, "/eth/v1/node/version") or {}).get("version"),
                    "seconds": time.monotonic() - begin,
                    "api_seconds": api_after,
                    "cpu_seconds": sample_container(docker, client.container)["cpu_ns"] / 1e9,
                    "head_slot": node["head_slot"],
                    "peers": node["peers"],
                    "error": None,
                }
        time.sleep(1)
    return {**about, "seconds": None, "error": f"not at the head after {timeout} s"}


def sync(docker, cfg, args):
    host = host_info(docker)
    host["load_start"] = os.getloadavg()[0]
    begin = time.time()
    results = {}
    for client in cfg.clients:
        prepare(docker, cfg)
        print(f"syncing {client.name}", flush=True)
        try:
            results[client.name] = sync_one(docker, cfg, client, args.timeout)
        finally:
            # Kept, since it may be an earlier run's, hours in the making.
            remove(docker, cfg.name, keep_execution_data=True)
        seconds = results[client.name]["seconds"]
        print(f"{client.name}: {'failed' if seconds is None else f'{seconds:.0f} s'}", flush=True)
    host["load_end"] = os.getloadavg()[0]
    return {
        "type": "sync",
        "name": cfg.name,
        "network": cfg.network,
        "begin": begin,
        "reference": cfg.reference_url or "wall clock",
        "host": host,
        "clients": {
            client.name: {**results[client.name], "execution": client.execution and client.execution.image}
            for client in cfg.clients
        },
    }


def start(docker, cfg):
    prepare(docker, cfg)
    for client in cfg.clients:
        create(docker, cfg, client)
    for client in cfg.clients:
        docker.call("POST", f"/containers/{client.container}/start")
    for client in cfg.clients:
        print(f"{client.name}: {api_url(docker, client)}")


# --- Report -----------------------------------------------------------------


def table(header, rows):
    lines = [header, ["---"] * len(header), *rows]
    return "\n".join("| " + " | ".join(str(cell).replace("|", "\\|") for cell in line) + " |" for line in lines)


def number(value, pattern="{:.0f}", scale=1):
    return "n/a" if value is None else pattern.format(value / scale)


def host_line(host):
    return (
        f"{host['cpu']}, {host['cores']} cores, {host['os']}; Docker {host['docker']} ({host['docker_os']},"
        f" {host['docker_cores']} cores, {host['docker_memory'] / 2**30:.0f} GiB);"
        f" load average {host['load_start']:.1f} at the start, {host['load_end']:.1f} at the end"
    )


def commands(entries):
    lines = []
    for name, entry in entries:
        digest = entry["digests"][0].partition("@")[2] if entry["digests"] else f"local image {entry['image_id']}"
        command = json.dumps((entry["entrypoint"] or []) + (entry["args"] or []))
        lines.append(f"- {name}: `{entry['image']}` ({digest})\n  - `{command}`")
        if entry["env"]:
            lines.append(f"  - environment `{json.dumps(entry['env'])}`")
    return "\n".join(lines)


def render_measure(result):
    clients = result["clients"]
    when = datetime.fromtimestamp(result["begin"], timezone.utc)
    parts = [f"## {result['name']}: {result['network']}, {result['window_seconds']:.0f} s from {when:%Y-%m-%d %H:%M} UTC"]
    if not any(client["execution"] for client in clients.values()):
        barred = ", ".join(kind for kind, template in BEACON_KINDS.items() if template["no_engine"] is None)
        parts.append(
            "**No client had an execution client.** None of them validated a payload, which leaves out work a real"
            f" node does, and these kinds cannot take part that way: {barred}."
        )
    if result["warnings"]:
        parts.append("**Warnings**\n\n" + "\n".join(f"- {warning}" for warning in result["warnings"]))

    def usage_row(entry):
        return [
            number(entry["cpu_percent"], "{:.1f}%"),
            number(entry["anon_median"], "{:.0f} MiB", 2**20),
            number(entry["anon_max"], "{:.0f} MiB", 2**20),
            number(entry["disk"], "{:.2f} GiB", 2**30),
            number(entry["received_per_second"], "{:.0f} KiB/s", 2**10),
            number(entry["sent_per_second"], "{:.0f} KiB/s", 2**10),
        ]

    columns = ["CPU (100% = one core)", "Memory, median", "Memory, max", "Disk", "Received", "Sent"]
    parts.append(table(
        ["Client", "Version", *columns, "Peers", "Synced"],
        [
            [name, client["version"] or "n/a", *usage_row(client["beacon"]), number(client["peers_median"]),
             f"{client['synced_samples']}/{client['samples']}"]
            for name, client in clients.items()
        ],
    ))
    engines = [(name, client["execution"]) for name, client in clients.items() if client["execution"]]
    if engines:
        parts.append("Their execution clients:\n\n" + table(
            ["Of", "Image", *columns], [[name, entry["image"], *usage_row(entry)] for name, entry in engines]
        ))

    first, stop = result["slots"]
    parts.append(
        f"Seconds into the slot at which each client announced it, over the {stop - first} whole slots of the window."
        " Missed counts slots another client announced."
    )
    rows = []
    for name in clients:
        row = [name]
        for topic in EVENTS:
            entry = result["events"][topic][name]
            row += ["n/a"] * 3 if entry is None else [
                number(entry["median"], "{:.2f}"), number(entry["p95"], "{:.2f}"),
                f"{len(entry['missed'])}/{entry['slots']}",
            ]
        rows.append(row)
    short = {"execution_payload_available": "payload"}
    parts.append(table(
        ["Client", *(f"{short.get(topic, topic)} {what}" for topic in EVENTS for what in ("median", "p95", "missed"))],
        rows,
    ))
    entries = [(name, client["beacon"]) for name, client in clients.items()]
    entries += [(f"{name}, execution", entry) for name, entry in engines]
    p2p = "published" if result["published_p2p"] else "not published, so every client only dialled out"
    parts.append(
        f"**Conditions**\n\n- {host_line(result['host'])}\n- {result['warmup_seconds']} s of warm-up after all"
        f" were synced; P2P ports {p2p}\n{commands(entries)}"
    )
    return "\n\n".join(parts)


def render_sync(result):
    when = datetime.fromtimestamp(result["begin"], timezone.utc)
    parts = [
        f"## {result['name']}: {result['network']}, sync from empty, {when:%Y-%m-%d %H:%M} UTC",
        "One client at a time, from container start until its head was within a slot of the reference"
        f" ({result['reference']}).",
        table(
            ["Client", "Version", "Execution client", "Time", "API up after", "CPU time", "Peers", "Outcome"],
            [
                [name, client.get("version") or "n/a", client["execution"] or "none",
                 number(client["seconds"], "{:.0f} s"), number(client.get("api_seconds"), "{:.0f} s"),
                 number(client.get("cpu_seconds"), "{:.0f} s"), number(client.get("peers")),
                 (client["error"] or "synced").splitlines()[0]]
                for name, client in result["clients"].items()
            ],
        ),
        f"**Conditions**\n\n- {host_line(result['host'])}\n{commands(result['clients'].items())}",
    ]
    return "\n\n".join(parts)


def render_report(result):
    return {"measure": render_measure, "sync": render_sync}[result["type"]](result)


# --- Command line -----------------------------------------------------------


def write_result(result, output):
    stamp = datetime.fromtimestamp(result["begin"], timezone.utc)
    path = Path(output or f"side-by-side-{result['name']}-{result['type']}-{stamp:%Y%m%dT%H%M%SZ}.json")
    path.write_text(json.dumps(result, indent=1) + "\n")
    print(f"wrote {path}")
    for warning in result.get("warnings", []):
        print(f"warning: {warning}")


def positive(text):
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return value


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands_ = parser.add_subparsers(dest="command", required=True)

    def command(name, text):
        sub = commands_.add_parser(name, help=text)
        sub.add_argument("--config", required=True, help="the run's TOML file")
        return sub

    sub = command("sync", "time each client's sync from an empty directory, one at a time")
    sub.add_argument("--timeout", type=positive, default=3600, help="seconds to give each client (%(default)s)")
    sub.add_argument("--output", help="JSON file to write")
    command("start", "start every client")
    sub = command("measure", "wait for sync, warm up, then measure the started clients")
    sub.add_argument("--seconds", type=positive, required=True, help="length of the window")
    sub.add_argument("--warmup", type=int, default=300, help="seconds between sync and the window (%(default)s)")
    sub.add_argument("--interval", type=positive, default=10, help="seconds between samples (%(default)s)")
    sub.add_argument("--sync-timeout", type=positive, default=3600, help="seconds to wait for sync (%(default)s)")
    sub.add_argument("--output", help="JSON file to write")
    sub = command("stop", "remove the run's containers, volumes and network")
    sub.add_argument(
        "--keep-execution-data", action="store_true",
        help="keep the execution clients' volumes for the next start",
    )
    sub = commands_.add_parser("report", help="render result files as Markdown")
    sub.add_argument("files", nargs="+")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    if args.command == "report":
        print("\n\n".join(render_report(json.loads(Path(file).read_text())) for file in args.files))
        return
    cfg = load_config(args.config)
    docker = Docker.from_env()
    if args.command == "start":
        start(docker, cfg)
    elif args.command == "stop":
        remove(docker, cfg.name, args.keep_execution_data)
    elif args.command == "measure":
        write_result(measure(docker, cfg, args), args.output)
    elif args.command == "sync":
        write_result(sync(docker, cfg, args), args.output)


if __name__ == "__main__":
    try:
        main()
    except Error as err:
        sys.exit(f"error: {err}")
    except KeyboardInterrupt:
        sys.exit("interrupted; `stop` removes the run's containers")
