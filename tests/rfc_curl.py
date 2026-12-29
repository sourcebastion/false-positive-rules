"""Offline comparison for the experimental RFC curl documentation filter."""

from pathlib import Path
import subprocess
import tempfile

from check import API_RULE, ENV, VERSIONS, digest, scan


EXAMPLES = [
    ("example.com/", "Basic", "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
    ("example.com/", "Basic", "dGVzdDoxMjPCow=="),
    ("server.example.com/token", "Basic", "czZCaGRSa3F0MzpnWDFmQmF0M2JW"),
    ("server.example.com/resource", "Bearer", "mF_9.B5f-4.1JqM"),
]


def main():
    tool = "betterleaks"
    version = subprocess.check_output([tool, "version"], env=ENV, text=True)
    if version.strip() != VERSIONS[tool]:
        raise RuntimeError("Unexpected Betterleaks version")
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / "cases"
        tree.mkdir()
        targets, controls = set(), set()
        for i, (host, scheme, token) in enumerate(EXAMPLES):
            line = f'curl https://{host} -H "Authorization: {scheme} {token}"'
            changed = "X" + token[1:]
            neighbor = digest(f"neighbor-{i}")
            for name, text, value in [
                (f"doc{i}.md", line, token),
                (f"script{i}.sh", line, token),
                (f"changed{i}.md", line.replace(token, changed), changed),
                (f"host{i}.md", line.replace("example.com", "exmaple.com"), token),
                (f"suffix{i}.md", line.replace("example.com", "example.com.invalid"), token),
                (f"extra{i}.md", line + " --verbose", token),
            ]:
                (tree / name).write_text(f'{text}\napi_key = "{neighbor}"\n')
                group = targets if name.startswith("doc") else controls
                group.add((name, 1, "curl-auth-header", value))
                controls.add((name, 2, API_RULE, neighbor))
        before = scan(tool, tree)
        if not (targets | controls) <= before:
            raise RuntimeError("Missing baseline RFC examples or controls")
        after = scan(tool, tree, "build/rfc-curl.toml")
        if after != before - targets:
            raise RuntimeError("Unexpected RFC filter changes")
        print(f"PASS RFC curl: removed {len(targets)}, retained {len(after)}")


if __name__ == "__main__":
    main()
