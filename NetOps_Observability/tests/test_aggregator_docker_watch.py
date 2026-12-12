# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Container-log self-heal (cx-docker-watch.sh) — 2026-12-12 lab incident.

After a host reboot dockerd took over two minutes to answer Vector's first
"list containers" call. The docker_logs source logged "Listing currently
running containers failed" and ended for good; the container stayed `healthy`
and no application log was collected until someone restarted it. During those
23 minutes vector_containers_watched_total was not exported at all; it read 25
straight after the restart.

What these tests pin, with the real wrapper against a real HTTP exporter:
  * no container ever followed -> graceful stop, exit 75, a stated reason;
  * one followed container is enough, even if it never logs a line;
  * restarts are bounded, the bound survives the restart and expires;
  * no restart when the count cannot be kept, the exporter is unreadable or
    the config is invalid — each said out loud;
  * only the compose aggregator enables it.
"""

import http.server
import os
import shutil
import signal
import subprocess
import threading
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
VEC_DIR = ROOT / "deployment" / "docker" / "vector"
WRAPPER = VEC_DIR / "cx-enrichment-reload.sh"
COMPOSE = ROOT / "deployment" / "docker" / "docker-compose.yml"
HELM_PIPELINE = ROOT / "deployment" / "helm" / "correlix" / "templates" / "pipeline.yaml"

BUSYBOX = shutil.which("busybox")

pytestmark = pytest.mark.skipif(shutil.which("wget") is None,
                                reason="wget not on PATH (the image ships busybox wget)")

ALIVE = ('vector_containers_watched_total{component_id="docker",component_kind="source",'
         'component_type="docker_logs",host="b5de4251b176"} 25 1797119311686\n')
# What the exporter said while the source was dead: everything but that series.
DEAD = ("# HELP vector_uptime_seconds uptime_seconds\n"
        "# TYPE vector_uptime_seconds gauge\n"
        'vector_uptime_seconds{host="b5de4251b176"} 1109 1797114521000\n'
        'vector_component_received_events_total{component_id="syslog_in",'
        'component_kind="source",component_type="syslog",host="h"} 9592 1797114521000\n')


@pytest.fixture(params=["dash"] + (["busybox"] if BUSYBOX else []))
def shell(request, tmp_path):
    """(argv prefix, PATH): dash, and the busybox userland the image ships.
    wget stays the host's — see test_router_lane_watch.py::bb_path."""
    if request.param == "dash":
        return ["dash"], os.environ["PATH"]
    d = tmp_path / "bb"
    d.mkdir()
    for applet in ("awk", "sleep", "kill", "md5sum", "cut", "dirname", "cat", "date"):
        (d / applet).symlink_to(BUSYBOX)
    return [BUSYBOX, "sh"], f"{d}:{os.environ['PATH']}"


@pytest.fixture
def serve():
    servers = []

    def start(body):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # http.server API name
                data = body.encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"http://127.0.0.1:{srv.server_port}/metrics"

    yield start
    for srv in servers:
        srv.shutdown()


class Run:
    def __init__(self, tmp_path, shell, url, **env_over):
        self.state = tmp_path / "heals"
        self.mark = tmp_path / "vector-got-term"
        stub = tmp_path / "vector-stub"
        stub.write_text("#!/bin/sh\n"
                        f"trap 'echo term > {self.mark}; exit 0' TERM\n"
                        "while :; do sleep 1; done\n")
        stub.chmod(0o755)
        csv = tmp_path / "device_tenant.csv"
        csv.write_text("identity,tenant_id\n")
        argv, path = shell
        env = {**os.environ, "PATH": path,
               "CX_VECTOR_BIN": str(stub), "CX_ENRICHMENT_CSV": str(csv),
               "CX_ENRICHMENT_POLL_SECONDS": "1",
               "CX_DOCKER_WATCH": "1", "CX_DOCKER_WATCH_POLL_SECONDS": "1",
               "CX_DOCKER_WATCH_STRIKES": "2", "CX_DOCKER_WATCH_METRICS_URL": url,
               "CX_DOCKER_WATCH_FETCH_TIMEOUT_SECONDS": "3",
               "CX_DOCKER_WATCH_STATE": str(self.state), **env_over}
        self.proc = subprocess.Popen([*argv, str(WRAPPER)], env=env,
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE, text=True)

    def finish(self):
        """Wait for the wrapper to end by itself."""
        try:
            _, err = self.proc.communicate(timeout=60)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
        return self.proc.returncode, err

    def stays_up(self, seconds=6):
        """It must outlive several polls; then stop it like `docker stop`."""
        time.sleep(seconds)
        assert self.proc.poll() is None, self.proc.communicate()[1]
        self.proc.send_signal(signal.SIGTERM)
        return self.finish()


def test_a_source_that_ended_at_start_is_restarted(tmp_path, shell, serve):
    run = Run(tmp_path, shell, serve(DEAD))
    code, err = run.finish()
    assert code == 75, err
    assert run.mark.exists(), "vector must be stopped gracefully (TERM)"
    assert "CONTAINER LOGS STOPPED" in err and "restart 1 of 3" in err
    assert "stopped by cx-docker-watch" in err and "exiting 75" in err
    assert "kafka" not in err, "the lane watcher's reason must not be reported"
    assert run.state.read_text().split()[0] == "1"


def test_a_live_source_is_left_alone(tmp_path, shell, serve):
    run = Run(tmp_path, shell, serve(DEAD + ALIVE))
    code, err = run.stays_up()
    assert code == 0, err
    assert "25 containers followed" in err
    assert "STOPPED" not in err and not run.state.exists()


def test_restarts_are_bounded_across_restarts(tmp_path, shell, serve):
    url = serve(DEAD)
    first = int(time.time()) - 60
    (tmp_path / "heals").write_text(f"2 {first}\n")
    code, err = Run(tmp_path, shell, url).finish()
    assert code == 75 and "restart 3 of 3" in err, err
    assert (tmp_path / "heals").read_text() == f"3 {first}\n", "the window must not slide"

    (tmp_path / "vector-got-term").unlink()
    code, err = Run(tmp_path, shell, url).stays_up()
    assert code == 0, err
    assert err.count("CONTAINER LOGS NOT COLLECTED") == 1, err


@pytest.mark.parametrize("content", ["expired", "garbage here", "", "3 99999999999"])
def test_an_old_or_unusable_count_does_not_block_a_restart(tmp_path, shell, serve, content):
    if content == "expired":
        content = f"3 {int(time.time()) - 3601}\n"
    (tmp_path / "heals").write_text(content)
    code, err = Run(tmp_path, shell, serve(DEAD)).finish()
    assert code == 75 and "restart 1 of 3" in err, err


def test_no_restart_when_the_count_cannot_be_kept(tmp_path, shell, serve):
    run = Run(tmp_path, shell, serve(DEAD),
              CX_DOCKER_WATCH_STATE=str(tmp_path / "missing" / "heals"))
    code, err = run.stays_up()
    assert code == 0, err
    assert err.count("NOT restarting") == 1, err


def test_an_unreadable_exporter_is_not_a_dead_source(tmp_path, shell):
    code, err = Run(tmp_path, shell, "http://127.0.0.1:9/metrics").stays_up()
    assert code == 0, err
    assert err.count("check paused") == 1, err
    assert "STOPPED" not in err


def test_invalid_config_is_said_and_never_restarts(tmp_path, shell, serve):
    code, err = Run(tmp_path, shell, serve(DEAD), CX_DOCKER_WATCH_STRIKES="0").stays_up(3)
    assert code == 0, err
    assert "INVALID CONFIG CX_DOCKER_WATCH_STRIKES" in err
    assert "cx-docker-watch had exited with status 64" in err


def test_only_the_compose_aggregator_enables_it():
    services = yaml.safe_load(COMPOSE.read_text())["services"]
    enabled = [name for name, svc in services.items()
               if isinstance(svc.get("environment"), dict)
               and "CX_DOCKER_WATCH" in svc["environment"]]
    assert enabled == ["vector-aggregator"]
    agg = services["vector-aggregator"]
    assert str(agg["environment"]["CX_DOCKER_WATCH"]) == "1"
    assert any(v.split(":")[1] == "/var/lib/vector" for v in agg["volumes"]), (
        "the restart count must be on a volume or it cannot bound anything")
    # A pod has no docker socket: there the source never works and a restart
    # would only interrupt the other lanes.
    assert "CX_DOCKER_WATCH" not in HELM_PIPELINE.read_text()
