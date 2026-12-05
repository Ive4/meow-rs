#!/bin/sh
set -eu

fork=$(CDPATH= cd "$(dirname "$0")/.." && pwd -P)
if command -v python >/dev/null 2>&1; then
    python_default=python
else
    python_default=python3
fi

"${PYTHON:-$python_default}" - "$fork" "$@" <<'PY'
from pathlib import Path
import subprocess
import sys
import tomllib

upstream = "80816302e7ad8f868fdf1619a11bf3c8121696dd"
patched = {
    "meow-anytls", "meow-api", "meow-common", "meow-config", "meow-dns",
    "meow-listener", "meow-proxy", "meow-rules", "meow-transport", "meow-tunnel",
}
family = patched | {"meow-lwip", "meow-trie"}
root = Path(sys.argv[1])
git_command = ["git", "--no-replace-objects", "-C", str(root)]


def require(condition, message):
    if not condition:
        sys.exit(f"FlClash patchset: {message}")


def git(*args):
    return subprocess.check_output([*git_command, *args], encoding="utf-8").strip()


def toml(path):
    with path.open("rb") as file:
        return tomllib.load(file)


def committed_file(path, missing):
    result = subprocess.run(
        [*git_command, "cat-file", "blob", f"{revision}:{path}"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", check=False,
    )
    require(result.returncode == 0, missing)
    return result.stdout


require(len(sys.argv) <= 3, "usage: check-flclash-patchset.sh [app/Cargo.toml]")
revision = git("rev-parse", "--verify", "HEAD^{commit}")
provenance = committed_file("FLCLASH-PATCHES.md",
                            "missing committed FLCLASH-PATCHES.md and the 10 crate provenance entries")
require(upstream in provenance, "missing upstream revision")
require(git("rev-parse", "v0.28.0^{commit}") == upstream, "v0.28.0 resolves to an unexpected commit")
require(not subprocess.call([*git_command, "merge-base", "--is-ancestor", upstream, revision]),
        "HEAD does not descend from the recorded upstream commit")

entries = {}
for line in provenance.splitlines():
    if line.startswith("| meow-"):
        name, source, notice, _reason = (part.strip() for part in line.strip("|").split("|"))
        require(name not in entries, f"duplicate provenance entry for {name}")
        entries[name] = (source, notice)
require(entries.keys() == patched, "expected provenance entries for exactly the 10 patched crates")

workspace = tomllib.loads(committed_file("Cargo.toml", "missing committed workspace manifest"))["workspace"]
version = workspace["package"]["version"]
for name in sorted(family):
    member = f"crates/{name}"
    manifest = tomllib.loads(committed_file(f"{member}/Cargo.toml", f"missing committed manifest for {name}"))
    package = manifest["package"]
    require(member in workspace["members"] and package["name"] == name,
            f"{name} is missing from the fork workspace")
    package_version = package["version"]
    if package_version == {"workspace": True}:
        package_version = workspace["package"]["version"]
    require(package_version == version, f"{name} is not version {version}")
    dependency = workspace["dependencies"]["lwip" if name == "meow-lwip" else name]
    require(dependency.get("package", name) == name and dependency.get("path") == member
            and dependency.get("version") == version,
            f"{name} does not resolve to the matching crate in the fork workspace")
    if name not in patched:
        continue
    source, notice = (value.strip("\x60") for value in entries[name])
    require(source == f"core/rust/vendor/{name}", f"incorrect FlClash vendored path for {name}")
    expected_notice = f"{member}/LICENSE" if name == "meow-anytls" else "LICENSE"
    require(notice == expected_notice, f"incorrect MIT notice path for {name}")
    committed_file(notice, f"missing committed MIT notice for {name}")
    require(git("diff", "--no-ext-diff", "--name-only", upstream, revision, "--", notice) == "",
            f"changed MIT notice for {name}")
    require(git("diff", "--no-ext-diff", "--name-only", "--diff-filter=AM", upstream, revision, "--", f"{member}/src"),
            f"missing source patch for {name}")

print(f"FlClash patchset: 10 patched crates with provenance and MIT notices, 12 workspace dependencies at {version}")

if len(sys.argv) == 3:
    app = Path(sys.argv[2])
    patches = toml(app).get("patch", {}).get("crates-io", {})
    require({name for name in patches if name.startswith("meow-")} == family,
            "app [patch.crates-io] must pin all 12 meow dependencies")
    url = patches["meow-common"].get("git")
    require(url and all(patches[name].get("git") == url and patches[name].get("rev") == revision
                        for name in family),
            f"app manifest must pin the same Git URL and exact fork commit {revision} for the whole family")
    packages = [package for package in toml(app.with_name("Cargo.lock"))["package"]
                if package["name"].startswith("meow-")]
    require(len(packages) == len(family) and {package["name"] for package in packages} == family,
            "app Cargo.lock must contain exactly one entry per meow dependency")
    require(all(package["version"] == version
                and package.get("source") == f"git+{url}?rev={revision}#{revision}"
                for package in packages),
            "app Cargo.lock does not resolve the whole meow family at the pinned fork commit")
    print(f"FlClash patchset: app manifest and lock use one meow Git source at {revision}")
PY
