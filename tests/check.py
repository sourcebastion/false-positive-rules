"""Exercise the actual scanners on generated, nonfunctional test data."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OPENCLAW = "ui/src/i18n/.i18n/ca.tm.jsonl"
HOME_ASSISTANT = "homeassistant/components/synthetic/strings.json"
REFERENCE = "[%key:common::config_flow::data::password%]"
API_RULE = "generic-api-key"
PASSWORD_RULE = "generic-password"
VERSIONS = {"gitleaks": "8.30.1", "betterleaks": "1.10.1"}
ENV = {k: v for k, v in os.environ.items()
       if not k.startswith(("GITLEAKS_", "BETTERLEAKS_"))}


def digest(label):
    return hashlib.sha256(("synthetic-control-" + label).encode()).hexdigest()


def fixtures(tree):
    cache = digest("translation")
    keys = [digest(str(length))[:length] for length in (32, 40, 64)]
    rows = [{"api_key": key} for key in keys]
    rows += [
        {"cache_key": cache, "segment_id": "synthetic", "api_key": keys[0]},
        {"cache_key": keys[1]},
    ]
    for name in (OPENCLAW, "unrelated/ca.tm.jsonl"):
        path = tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(row, separators=(",", ":")) + "\n"
                                for row in rows))

    values = [REFERENCE, REFERENCE + "-" + keys[2], keys[2] + "-" + REFERENCE,
              keys[2], "TEST_PASSWORD", "[%key:component::synthetic::password%]"]
    for name in (HOME_ASSISTANT, "homeassistant/components/synthetic/runtime.json",
                 "unrelated/strings.json"):
        path = tree / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps([{"password": v} for v in values], indent=2))
    return cache, keys, values


def scan(tool, tree, config=None):
    report = tree.parent / "report.json"
    report.unlink(missing_ok=True)
    args = [tool, "dir", str(tree), "--no-banner", "--report-format", "json",
            "--report-path", str(report), "--exit-code", "42"]
    if config:
        args.extend(["--config", str(ROOT / config)])
    result = subprocess.run(args, cwd=tree.parent, env=ENV, capture_output=True,
                            timeout=60)
    if result.returncode != 42 or not report.is_file():
        raise RuntimeError(f"{tool} {config or 'defaults'}: exit {result.returncode}")
    rows = json.loads(report.read_text())
    report.unlink()
    return {(Path(row["File"]).relative_to(tree).as_posix(), row["StartLine"],
             row["RuleID"], row["Secret"]) for row in rows}


def check(tool, tree, cache, keys, values):
    version = subprocess.check_output([tool, "version"], text=True, env=ENV).strip()
    if version != VERSIONS[tool]:
        raise RuntimeError(f"Expected {tool} {VERSIONS[tool]}, got {version}")
    baseline = scan(tool, tree)
    controls = {(OPENCLAW, i, API_RULE, key) for i, key in enumerate(keys, 1)}
    controls.update({(OPENCLAW, 4, API_RULE, keys[0]),
                     (OPENCLAW, 5, API_RULE, keys[1]),
                     ("unrelated/ca.tm.jsonl", 4, API_RULE, cache)})
    target = (OPENCLAW, 4, API_RULE, cache)
    profiles = [("gitleaks/openclaw.toml" if tool == "gitleaks"
                 else "build/openclaw.toml", target)]
    if tool == "betterleaks":
        profiles.append(("build/home-assistant.toml",
                         (HOME_ASSISTANT, 3, PASSWORD_RULE, REFERENCE)))
        controls.update((HOME_ASSISTANT, 3 + 3*i, PASSWORD_RULE, value)
                        for i, value in enumerate(values[1:], 1))
        controls.update((name, 3, PASSWORD_RULE, REFERENCE)
                        for name in ("homeassistant/components/synthetic/runtime.json",
                                     "unrelated/strings.json"))
    for config, hit in profiles:
        if not (controls | {hit}) <= baseline:
            raise RuntimeError(f"{tool}: missing baseline controls for {config}")
        actual = scan(tool, tree, config)
        if actual != baseline - {hit}:
            raise RuntimeError(f"{tool}: unexpected finding changes with {config}")
        print(f"PASS {tool} {version} {config}: removed 1, retained {len(actual)}")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / "scan"
        data = fixtures(tree)
        for scanner in VERSIONS:
            check(scanner, tree, *data)
