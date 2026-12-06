# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Correlix

"""Tracker 526: gnmic targets come from the inventory, in both deployment modes.

The shipped gnmic configs carried seven literal 172.40.40.x lab targets: every
install redialled them every 10 s and nothing reported it. Now the api writes
the target list (internal/gnmitargets) into the enrichment directory and gnmic's
file loader reads it. These checks pin the seams the Go tests cannot see:

  * neither gnmic config (compose or the Helm-staged copy) has a static target,
    and both load the file the api writes, with env expansion on;
  * compose and the Helm chart both mount the enrichment directory into gnmic;
  * every vendor-profile gNMI binding names subscriptions that exist in
    gnmic.yaml and are tagged with the binding's own vendor;
  * every password variable a binding can reference is declared to gnmic in
    compose AND in the chart — and none starts with GNMIC (gnmic merges every
    GNMIC_* variable into its config tree);
  * no lab address remains in a product gnmic file.
"""
from __future__ import annotations

import json
import os
import re

import yaml

ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), ".."))
GNMIC_FILES = [
    os.path.join(ROOT, "deployment", "docker", "gnmic", n)
    for n in ("gnmic.yaml", "gnmic-correlation.yaml")
] + [
    os.path.join(ROOT, "deployment", "helm", "correlix", "files", "gnmic", n)
    for n in ("gnmic.yaml", "gnmic-correlation.yaml")
]
COMPOSE = os.path.join(ROOT, "deployment", "docker", "docker-compose.yml")
HELM_PIPELINE = os.path.join(ROOT, "deployment", "helm", "correlix", "templates", "pipeline.yaml")
PROFILES = os.path.join(ROOT, "src", "backend", "internal", "vendorprofile", "profiles")
TARGET_FILE = "/app/enrichment/gnmic_targets.json"


def load(path: str) -> dict:
    with open(path) as fh:
        return yaml.safe_load(fh)


def read(path: str) -> str:
    with open(path) as fh:
        return fh.read()


def bindings() -> list[tuple[str, str, dict]]:
    out = []
    for name in sorted(os.listdir(PROFILES)):
        if name.endswith(".json"):
            doc = json.loads(read(os.path.join(PROFILES, name)))
            for prof in doc.get("profiles") or []:
                if prof.get("gnmi_telemetry"):
                    out.append((f"{doc['vendor']}/{prof['platform']}", doc["vendor"], prof["gnmi_telemetry"]))
    return out


def test_no_gnmic_config_carries_a_static_target():
    for path in GNMIC_FILES:
        cfg = load(path)
        assert "targets" not in cfg, f"{path}: static targets are back — they come from the inventory"
        assert "172.40.40" not in read(path), f"{path}: a lab address in a product file"


def test_every_gnmic_config_loads_the_api_written_target_file():
    for path in GNMIC_FILES:
        loader = load(path).get("loader") or {}
        assert loader.get("type") == "file", f"{path}: loader {loader}"
        assert loader.get("path") == TARGET_FILE, f"{path}: loader path {loader.get('path')}"
        # The password is a $NAME reference only gnmic's environment resolves.
        assert loader.get("expand-env") is True, f"{path}: expand-env must be on"
        assert "skip-verify" not in load(path), f"{path}: a global skip-verify disables TLS checks for every target"


def test_the_target_file_name_matches_the_go_writer():
    src = read(os.path.join(ROOT, "src", "backend", "internal", "gnmitargets", "gnmitargets.go"))
    m = re.search(r'const FileName = "([^"]+)"', src)
    assert m and TARGET_FILE.endswith("/" + m.group(1)), "gnmitargets.FileName and the loader path disagree"


def test_compose_and_helm_mount_the_enrichment_directory_into_gnmic():
    svc = load(COMPOSE)["services"]["gnmic"]
    assert "../../data/api/enrichment:/app/enrichment:ro" in svc["volumes"], svc["volumes"]
    helm = read(HELM_PIPELINE)
    block = helm[helm.index("name: gnmic\n"):]
    block = block[:block.index("{{- end }}\n{{-") if "{{- end }}\n{{-" in block else len(block)]
    assert "mountPath: /app/enrichment, subPath: enrichment, readOnly: true" in block, \
        "the chart's gnmic pod does not mount the shared enrichment directory"


def test_every_binding_subscription_exists_and_carries_its_vendor_tag():
    cfg = load(GNMIC_FILES[0])
    subs = cfg["subscriptions"]
    tagged = {}
    for proc, vendor in (("vendor-nokia", "nokia"), ("vendor-arista", "arista")):
        pats = cfg["processors"][proc]["event-add-tag"]["tags"]
        for name in subs:
            if any(re.fullmatch(p.strip("^$"), name) for p in pats):
                tagged[name] = vendor
    found = bindings()
    assert {b[0] for b in found} >= {"nokia/srlinux", "arista/eos"}, found
    for pid, vendor, g in found:
        for s in g["subscriptions"]:
            assert s in subs, f"{pid}: subscription {s!r} is not defined in gnmic.yaml"
            assert tagged.get(s) == vendor, f"{pid}: subscription {s!r} is tagged {tagged.get(s)!r}, not {vendor!r}"


def test_every_password_reference_is_declared_to_gnmic_in_both_modes():
    env = load(COMPOSE)["services"]["gnmic"]["environment"]
    helm = read(HELM_PIPELINE)
    for pid, _vendor, g in bindings():
        var = g["password_env"]
        assert not var.startswith("GNMIC"), f"{pid}: {var} would be merged into gnmic's config tree"
        assert var in env, f"{pid}: compose does not give gnmic {var}"
        assert "${" + var + ":-" in str(env[var]), f"{pid}: {var} must come from .env (no literal password)"
        assert f'"{var}"' in helm, f"{pid}: the chart does not give gnmic {var}"


def test_compose_ships_no_device_password_default():
    env = load(COMPOSE)["services"]["gnmic"]["environment"]
    for key, value in env.items():
        if key.endswith("_PASSWORD") and key.startswith("GNMI_"):
            # ${NAME:-${OLD:-}} — empty unless the operator set one.
            assert re.fullmatch(r"\$\{" + key + r":-\$\{[A-Z_]+:-\}\}", str(value)), \
                f"{key}={value}: a device password default is a lab value in a product file"
