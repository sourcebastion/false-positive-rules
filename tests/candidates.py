"""Reproduce public false-positive reports without installing exceptions."""

import argparse
import base64
import json
from pathlib import Path
import re
import subprocess
import tempfile

from check import API_RULE, ENV, PASSWORD_RULE, VERSIONS, digest, scan


HASH = digest("asset")
MODULE_SUM = base64.b64encode(bytes.fromhex(digest("module"))).decode("ascii")
MODULE_LINE = f"example.org/demo/secret v1.2.3 h1:{MODULE_SUM}"
HEADER = "curl-auth-header"
BASIC_EXAMPLE = base64.b64encode(b"username:password").decode("ascii")
MONGO = "mongodb-connection-string"
REFERENCES = {
    "azure.json": "@Microsoft.KeyVault(SecretUri=https://example.vault.azure.net/secrets/database-password/)",
    "op.json": "op://Engineering/Database/password",
    "google.json": "projects/123456789012/secrets/payments-db/versions/latest",
    "docker.json": "/run/secrets/postgres_password",
    "tf.json": "var.database_admin_password",
}
# Fixture, expected Gitleaks detector, expected Betterleaks detector.
CASES = {
    "cdk.out/Demo.assets.json": (
        '{"objectKey":"' + HASH + '.zip"}', API_RULE, API_RULE),
    "Cargo.lock": (
        '[[package]]\ndependencies = [\n "libcrux-secrets",\n "libcrux-sha3",\n]',
        API_RULE, API_RULE),
    "request.sh": (
        'curl -H "Authorization: Bearer YOUR_API_TOKEN_HERE" https://example.org',
        HEADER, HEADER),
    "results.json": (
        '{\n  "tokenizer/tokenizer.json": "' + HASH + '"\n}', API_RULE, API_RULE),
    "App.pas": ("Password: WideString;", None, PASSWORD_RULE),
    "Dialog.dfm": ("object edtPassword: TEdit", None, PASSWORD_RULE),
    "package.json": (
        '{"dependencies":{"@inquirer/password":"^5.2.2"}}', None, PASSWORD_RULE),
    "Types.swift": ("let privateKey: P256.Signing.PrivateKey", API_RULE, None),
    "Widget.vue": (
        '<input v-model="anyValWithKeyInside" :followed-by-v2-attr-12="true" />',
        API_RULE, None),
    "sample.php": (
        "$this->load->model(['api_v3_clients', 'api_v3_order_items']);",
        API_RULE, None),
    "translations.json": (
        '{\n "message": "Access token",\n "0123456789abcdef": "Displayed text"\n}',
        API_RULE, None),
    "app.config": (
        '<section type="App.Core, Version=1.0.0.0, Culture=neutral, '
        'PublicKeyToken=b77a5c561934e089" />', None, None),
    "manual.md": ('api_key = "YOUR_API_KEY_HERE"', None, None),
    "basic.sh": (
        f'curl -H "Authorization: Basic {BASIC_EXAMPLE}" https://example.org',
        HEADER, HEADER),
    "bearer.sh": (
        'curl -H "Authorization: Bearer REPLACE_WITH_YOUR_ACCESS_TOKEN" https://example.org',
        HEADER, HEADER),
    "mongo-replace.md": (
        "mongodb://username:REPLACE_WITH_YOUR_PASSWORD@example.org/database", None, MONGO),
    "mongo-here.md": (
        "mongodb://username:YOUR_DATABASE_PASSWORD_HERE@example.org/database", None, MONGO),
    "en.json": ('{"password":"Sign in with your password"}', None, PASSWORD_RULE),
    "field-map.json": (
        '{"password":"#/components/schemas/AccountPassword"}', None, PASSWORD_RULE),
    "example.json": ('{"api_key":"' + "0123456789abcdef" * 4 + '"}', API_RULE, None),
    **{name: (json.dumps({"password": value}), None, PASSWORD_RULE)
       for name, value in REFERENCES.items()},
    "main.tf": ("password = var.database_admin_password", None, None),
    "storage.json": (
        '{"documentKey":"7f71e68e-3545-4a3c-a793-37db25853aad.pdf"}', API_RULE, API_RULE),
    "certificate.tf": ('key_algorithm = "EC_secp384r1"', API_RULE, API_RULE),
    "go.sum": (MODULE_LINE, None, None),
    "module.diff": ("+" + MODULE_LINE, API_RULE, API_RULE),
}

# Context probes only. Never load these into a scanner configuration.
# Each tuple pairs an expression with a near miss it must reject.
PROBES = {
    "module.diff": (
        r'\A\+example\.org/demo/secret v[0-9]+\.[0-9]+\.[0-9]+ h1:[A-Za-z0-9+/]{43}=\Z',
        f'+api_key = "{MODULE_SUM}"'),
    "storage.json": (
        r'"documentKey"\s*:\s*"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\.pdf"',
        CASES["storage.json"][0].replace("documentKey", "api_key")),
    "certificate.tf": (
        r'^key_algorithm[ \t]*=[ \t]*"EC_secp384r1"$',
        'api_key = "EC_secp384r1"'),
    "cdk.out/Demo.assets.json": (
        r'"objectKey"\s*:\s*"[a-f0-9]{64}\.zip"', f'"api_key":"{HASH}.zip"'),
    "Cargo.lock": (
        r'dependencies\s*=\s*\[\s*"libcrux-secrets",\s*"libcrux-sha3",\s*\]',
        'source = "registry+https://example.org/libcrux-secrets"'),
    "request.sh": (
        r'"Authorization: Bearer YOUR_API_TOKEN_HERE"',
        '"Authorization: Bearer YOUR_API_TOKEN_HERE-extra"'),
    "results.json": (
        r'"tokenizer/tokenizer\.json"\s*:\s*"[0-9a-f]{64}"', f'"token":"{HASH}"'),
    "App.pas": (r'^Password:\s*WideString;$', "Password := 'WideString';"),
    "Dialog.dfm": (r'^object edtPassword:\s*TEdit$', "Password = 'TEdit'"),
    "package.json": (
        r'"@inquirer/password"\s*:\s*"\^[0-9]+\.[0-9]+\.[0-9]+"',
        '"db_password":"^5.2.2"'),
    "basic.sh": (
        rf'"Authorization: Basic {re.escape(BASIC_EXAMPLE)}" https://example\.org\Z',
        f'"Authorization: Basic {BASIC_EXAMPLE}" https://service.invalid'),
    "bearer.sh": (
        r'"Authorization: Bearer REPLACE_WITH_YOUR_ACCESS_TOKEN" https://example\.org\Z',
        '"Authorization: Bearer REPLACE_WITH_YOUR_ACCESS_TOKEN-extra" https://example.org'),
    "mongo-replace.md": (
        r'\Amongodb://username:REPLACE_WITH_YOUR_PASSWORD@example\.org/database\Z',
        "mongodb://username:REPLACE_WITH_YOUR_PASSWORD@service.invalid/database"),
    "mongo-here.md": (
        r'\Amongodb://username:YOUR_DATABASE_PASSWORD_HERE@example\.org/database\Z',
        "mongodb://username:YOUR_DATABASE_PASSWORD_HERE-extra@example.org/database"),
    "en.json": (
        r'"password"\s*:\s*"Sign in with your password"',
        '{"password":"Sign in with your password123"}'),
    "field-map.json": (
        r'"password"\s*:\s*"#/components/schemas/AccountPassword"',
        '{"password":"#/components/schemas/AccountPassword-extra"}'),
    "example.json": (
        r'"api_key"\s*:\s*"(?:0123456789abcdef){4}"',
        '{"api_key":"' + "0123456789abcdef" * 3 + '0123456789abcde0"}'),
}


def check_probes():
    # Each probe has exactly one intended fixture. Check every other
    # example and every contrasting input for accidental overlap.
    for name, (pattern, _) in PROBES.items():
        probe = re.compile(pattern)
        matched = {path for path, (text, _, _) in CASES.items() if probe.search(text)}
        if matched != {name}:
            raise RuntimeError(f"{name}: unexpected matches {sorted(matched)}")
        for path, (_, contrast) in PROBES.items():
            if probe.search(contrast):
                raise RuntimeError(f"{name}: matched contrast for {path}")
        print(f"PASS probe {name}: target only, {len(PROBES)} contrasts rejected")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profiles", action="store_true", help="compare built profiles")
    args = parser.parse_args()
    check_probes()
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / "fixtures"
        for name, (text, _, _) in CASES.items():
            path = tree / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text + "\n")
        # Keep a synthetic credential next to a benign object name on one line.
        neighbor = digest("neighbor")
        mixed = ',"api_key":"' + neighbor + '"}'
        mixed_path = "cdk.out/Mixed.assets.json"
        text = CASES["cdk.out/Demo.assets.json"][0][:-1] + mixed
        (tree / mixed_path).write_text(text + "\n")
        match = re.search(PROBES["cdk.out/Demo.assets.json"][0], text)
        if not match or match.end() > text.index(mixed):
            raise RuntimeError("Asset probe crossed the field boundary")

        # A positive control ensures an empty or skipped scan cannot pass.
        (tree / "control.json").write_text('{"api_key":"' + HASH + '"}\n')
        for tool, column in (("gitleaks", 1), ("betterleaks", 2)):
            version = subprocess.check_output([tool, "version"], env=ENV, text=True)
            if version.strip() != VERSIONS[tool]:
                raise RuntimeError(f"Expected {tool} {VERSIONS[tool]}")
            hits = scan(tool, tree)
            if ("control.json", 1, API_RULE, HASH) not in hits:
                raise RuntimeError(f"{tool}: missing synthetic control")
            if (mixed_path, 1, API_RULE, neighbor) not in hits:
                raise RuntimeError(f"{tool}: missing adjacent synthetic control")
            observed = {(name, rule) for name, _, rule, _ in hits if name != mixed_path}
            expected = {(name, row[column]) for name, row in CASES.items() if row[column]}
            if observed != expected | {("control.json", API_RULE)}:
                raise RuntimeError(f"{tool}: review the candidate matrix")
            print(f"PASS {tool}: {len(expected)} of {len(CASES)} examples flagged")
            if args.profiles:
                check_profile_isolation(tool, tree, hits)

        for name, value in REFERENCES.items():
            text = json.dumps({"password": value, "api_key": neighbor})
            (tree / name).write_text(text + "\n")
        (tree / "storage.json").write_text(CASES["storage.json"][0][:-1] + mixed + "\n")
        (tree / "certificate.tf").write_text(
            CASES["certificate.tf"][0] + f'\napi_key = "{neighbor}"\n')
        (tree / "module.diff").write_text(f'+{MODULE_LINE}\n+api_key = "{neighbor}"\n')
        for tool in VERSIONS:
            hits = scan(tool, tree)
            if ("module.diff", 2, API_RULE, neighbor) not in hits:
                raise RuntimeError(f"{tool}: missing control beside module checksum")
            print(f"PASS {tool}: adjacent diff control")
            for name, line in (("storage.json", 1), ("certificate.tf", 2)):
                if (name, line, API_RULE, neighbor) not in hits:
                    raise RuntimeError(f"{tool}: missing control beside {name}")
            print(f"PASS {tool}: both metadata controls")
            for name in REFERENCES:
                if (name, 1, API_RULE, neighbor) not in hits:
                    raise RuntimeError(f"{tool}: missing control beside {name}")
            print(f"PASS {tool}: adjacent controls in {len(REFERENCES)} reference cases")
            if args.profiles:
                check_profile_isolation(tool, tree, hits)


def check_profile_isolation(tool, tree, baseline):
    """No opt-in profile should change any candidate or its nearby controls."""
    profiles = {
        "gitleaks": ["gitleaks/openclaw.toml"],
        "betterleaks": ["build/openclaw.toml", "build/home-assistant.toml",
                        "build/rfc-curl.toml"],
    }
    for config in profiles[tool]:
        if scan(tool, tree, config) != baseline:
            raise RuntimeError(f"{config}: changed unrelated candidate findings")
        print(f"PASS {config}: unchanged findings on {len(CASES)} candidates")


if __name__ == "__main__":
    main()
