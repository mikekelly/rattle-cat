#!/usr/bin/env python3
"""The build manifest: what the trusted build attests about the `ca` and `enroll` drivers.

Usage (right after `bazel build` of the verdict targets, under rattle-http's tools/slice-lock or
with RATTLE_SLICE set):
  RATTLE_SLICE=1 python3 -I acceptance/manifest.py [--config FILE]

It writes the manifest named by the configuration (default `bazel-bin/cat-build-manifest.json`,
next to the outputs) and prints why the build could not be attested, if it cannot. Exit status:
0 when the manifest is written and attestable; 1 when it is written but not attestable (the
launcher will refuse it too); 2 on bad usage or outside slice-lock; 3 when a driver is not built.

The launcher (`run.py --provider command`) recomputes the same facts with `collect` before it
launches anything and requires them to be exactly equal to the manifest (`check`). Equality binds
each executable to the sources, overrides, compiler and proof configuration that were in place
when the build ran, and refuses anything changed or copied since. The facts are deterministic:
no timestamps, sorted lists. docs/ACCEPTANCE.md, "Build manifest (B4)",
documents the format.

This is trusted test code (THEOREM.md A-LAUNCH). Standard library only, run with `-I`.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CODE = os.path.dirname(ROOT)
COMMAND_CONFIG = os.path.join(HERE, "command.json")

FORMAT = "rattle-cat-build-manifest-v1"
REQUIRED_COMPILER_SHA256 = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
ZERO_COMMIT, ZERO_SHA256 = "0" * 40, "0" * 64
ROLES = ("ca", "enroll")
SECTIONS = ("format", "output_root", "drivers", "revisions", "rattle", "module", "proof")
TOOLCHAIN_MODULE = "rattle"                 # Rattle's trusted base, bound by its commit and compiler digest
# Publication: every other module is a `git_override` pinned to a full commit of an https remote;
# the manifest binds the pin (from MODULE.bazel) and the fetched source tree's digest, not any
# sibling checkout. Only the toolchain may be a `local_path_override`.
COMMIT = re.compile(r"[0-9a-f]{40}")
REMOTE = re.compile(r"https://[A-Za-z0-9.-]+/[A-Za-z0-9._/-]+\.git")
GIT_PIN_KEYS = {"kind", "module_name", "commit", "remote", "strip_prefix", "source_sha256"}
RATTLE_RULES = "@rattle//bazel:rules.bzl"   # the only rules a driver's packages may load

# The proof-configuration scan. Each pattern runs on a BUILD file with its comments removed. Any
# match anywhere in a package of a driver's closure is a violation: the scan is deliberately
# coarser than one target, so that nothing in a scanned package can weaken a verdict.
FORBIDDEN = [
    ("proved_false", re.compile(r"\bproved\s*=\s*(?!True\b)")),
    ("unproved", re.compile(r"\bunproved(?:_tests)?\s*=\s*(?!\[\s*\])")),
    ("axioms", re.compile(r"\baxioms\s*=\s*(?!\[\s*\])")),
    ("foreign_code", re.compile(r"\b(?:cc_deps|rust_deps)\s*=\s*(?!None\b)")),
]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_or_none(path):
    try:
        return sha256_file(path)
    except OSError:
        return None


# ---------------------------------------------------------------------------------------------
# Configuration. Every path has the default that the real build uses; the tests point them at a
# stand-in workspace.


def paths(config):
    workspace = os.path.abspath(config.get("workspace", ROOT))
    code_root = os.path.abspath(config.get("code_root", CODE))
    return {
        "workspace": workspace,
        "code_root": code_root,
        "output_root": os.path.join(workspace, config.get("output_root", "bazel-bin")),
        "manifest": os.path.join(workspace, config.get("manifest", "bazel-bin/cat-build-manifest.json")),
        "module_bazel": os.path.join(code_root, config.get("module_bazel", "rattle-cat/MODULE.bazel")),
        "rattle": os.path.join(code_root, "rattle"),
    }


def verdict_path(config, role):
    return os.path.join(paths(config)["workspace"], config[role]["verdict"])


def target_of(config, role):
    """The driver's label: `target` in the configuration, else derived from `pkg/name.verdict`."""
    if "target" in config[role]:
        return config[role]["target"]
    rel = config[role]["verdict"]
    rel = rel.split("/", 1)[1] if rel.startswith("bazel-bin/") else rel
    pkg, _, base = rel.rpartition("/")
    return f"//{pkg}:{base.removesuffix('.verdict')}"


# ---------------------------------------------------------------------------------------------
# A small Starlark reader: comments, calls and string lists. Enough for BUILD and MODULE files
# written in the conventions' plain style; anything it cannot read is a violation, never a pass.


def strip_comments(text):
    out, i, n, quote = [], 0, len(text), None
    while i < n:
        c = text[i]
        if quote:
            if c == "\\":
                out.append(text[i:i + 2])
                i += 2
                continue
            if text.startswith(quote, i):
                out.append(quote)
                i += len(quote)
                quote = None
                continue
            out.append(c)
            i += 1
        elif c in "\"'":
            quote = c * 3 if text.startswith(c * 3, i) else c
            out.append(quote)
            i += len(quote)
        elif c == "#":
            while i < n and text[i] != "\n":
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _match_close(text, start):
    """Index just past the bracket that closes the one at `start`, skipping strings."""
    depth, i, quote = 0, start, None
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if text.startswith(quote, i):
                i += len(quote)
                quote = None
                continue
        elif c in "\"'":
            quote = c * 3 if text.startswith(c * 3, i) else c
            i += len(quote)
            continue
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def calls(text):
    """Top-level calls `f(...)` as (f, body)."""
    out, i = [], 0
    for m in re.finditer(r"^([A-Za-z_][A-Za-z0-9_.]*)\s*\(", text, re.M):
        if m.start() < i:
            continue
        end = _match_close(text, m.end() - 1)
        out.append((m.group(1), text[m.end():end - 1]))
        i = end
    return out


def string_kwargs(body):
    return dict(re.findall(r"\b([a-z_]+)\s*=\s*\"([^\"]*)\"", body))


def string_list(body, key):
    """The string labels of `key = [...]`, or None when it is anything but a list of literals."""
    m = re.search(rf"\b{key}\s*=\s*", body)
    if m is None:
        return []
    if not body.startswith("[", m.end()):
        return None
    end = _match_close(body, m.end())
    inner = body[m.end() + 1:end - 1]
    if re.sub(r'"[^"]*"|,|\s', "", inner) or re.match(r"\s*\+", body[end:]):
        return None
    return re.findall(r'"([^"]*)"', inner)


# ---------------------------------------------------------------------------------------------
# Facts


def git_revision(path, untracked=True):
    """(commit, clean). For the shared Rattle checkout only tracked files count: it holds untracked
    logs and downloads, and what it builds from is its tracked tree plus the pinned compiler."""
    try:
        commit = subprocess.run(["git", "-C", path, "rev-parse", "HEAD"], capture_output=True, text=True,
                                check=True).stdout.strip()
        dirty = subprocess.run(["git", "-C", path, "status", "--porcelain"]
                               + ([] if untracked else ["--untracked-files=no"]),
                               capture_output=True, text=True, check=True).stdout.strip()
        return commit, dirty == ""
    except (OSError, subprocess.CalledProcessError):
        return ZERO_COMMIT, False


def revisions(config):
    code_root = paths(config)["code_root"]
    out = []
    for repo in config.get("repos", []):
        commit, clean = git_revision(os.path.join(code_root, repo))
        out.append({"repo": repo, "commit": commit, "clean": clean})
    return out


def output_base(config):
    """Bazel's output base, from the output root (`<output_base>/execroot/...`); None if not one."""
    real = os.path.realpath(paths(config)["output_root"])
    i = real.find(os.sep + "execroot" + os.sep)
    return real[:i] if i > 0 else None


def fetched_dir(config, module_name):
    """Where Bazel put a non-registry module's fetched source (`external/<module>+`)."""
    base = output_base(config)
    return os.path.join(base, "external", module_name + "+") if base else None


def tree_sha256(path):
    """The digest of a fetched source tree: each file's path, executable bit and SHA-256, and each
    symlink's target, sorted; `.git` is excluded. None when `path` is not a directory."""
    if not path or not os.path.isdir(path):
        return None
    root = os.path.realpath(path)
    entries = []
    for d, dirs, files in os.walk(root):
        rel_d = os.path.relpath(d, root)
        links = [x for x in dirs if os.path.islink(os.path.join(d, x))]
        dirs[:] = sorted(x for x in dirs if x != ".git" and x not in links)
        for name in files + links:
            full = os.path.join(d, name)
            rel = os.path.normpath(os.path.join(rel_d, name))
            if os.path.islink(full):
                entries.append(f"L {rel} -> {os.readlink(full)}")
            else:
                x = "x" if os.stat(full).st_mode & 0o111 else "-"
                entries.append(f"F{x} {rel} {sha256_file(full)}")
    return hashlib.sha256("\n".join(sorted(entries)).encode()).hexdigest()


def rattle(config):
    rattle_dir = paths(config)["rattle"]
    commit, clean = git_revision(rattle_dir, untracked=False)
    compiler = sha256_or_none(os.path.join(rattle_dir, "rattle", "build", "rattle")) or ZERO_SHA256
    return {"commit": commit, "clean": clean, "compiler_sha256": compiler}


def module(config):
    p = paths(config)
    module_dir = os.path.dirname(p["module_bazel"])
    code_root = os.path.realpath(p["code_root"])
    overrides = []
    try:
        with open(p["module_bazel"]) as f:
            text = strip_comments(f.read())
    except OSError:
        text = None
    deps = []
    for func, body in calls(text or ""):
        if func == "bazel_dep":
            kw = string_kwargs(body)
            deps.append({k: kw[k] for k in ("name", "version") if k in kw})
            continue
        if not func.endswith("_override"):
            continue
        entry = {"kind": func} | string_kwargs(body)
        if func == "local_path_override" and "path" in entry:
            real = os.path.realpath(os.path.join(module_dir, entry["path"]))
            entry["repo"] = os.path.relpath(real, code_root)
        if func == "git_override" and "module_name" in entry:
            entry["source_sha256"] = tree_sha256(fetched_dir(config, entry["module_name"]))
        overrides.append(entry)
    overrides.sort(key=lambda o: (o.get("module_name", ""), o["kind"]))
    deps.sort(key=lambda d: d.get("name", ""))
    return {"module_bazel_sha256": sha256_or_none(p["module_bazel"]),
            "lock_sha256": sha256_or_none(os.path.join(module_dir, "MODULE.bazel.lock")),
            "deps": deps,
            "overrides": overrides}


def _module_sources(config, mod):
    """Module name -> (package-key prefix, source directory) for the modules the proof scan reads:
    the configured `scanned_modules` (the programme's libraries) from their fetched sources, and
    any non-toolchain local override from its directory (which attestation refuses anyway)."""
    code_root = paths(config)["code_root"]
    scanned = set(config.get("scanned_modules", []))
    out = {}
    for o in mod["overrides"]:
        name = o.get("module_name")
        if name is None or name == TOOLCHAIN_MODULE:
            continue
        if o["kind"] == "local_path_override" and "repo" in o:
            out[name] = (o["repo"], os.path.join(code_root, o["repo"]))
        elif o["kind"] == "git_override" and name in scanned:
            out[name] = (f"@{name}", fetched_dir(config, name) or os.path.join(os.devnull, name))
    for name in scanned - set(out):
        out[name] = (f"@{name}", os.path.join(os.devnull, name))    # scanned but not fetched: missing
    return out


def _parse_label(label, repo, pkg):
    """(module or None, package, name) for a label written in `repo`'s package `pkg`."""
    m = re.fullmatch(r"(?:@@?([A-Za-z0-9_.~+-]*))?(//)?([A-Za-z0-9_./+-]*)(?::([A-Za-z0-9_.+-]+))?", label)
    if m is None or (m.group(1) is not None and m.group(2) is None):
        return None
    mod, absolute, package, name = m.group(1), m.group(2), m.group(3), m.group(4)
    if not absolute:
        if package or name is None:
            return None
        package = pkg
    if name is None:
        name = package.rsplit("/", 1)[-1]
    return (mod or None), package.strip("/"), name


def proof(config, mod):
    """Scan the BUILD files of every package in the drivers' dependency closure."""
    code_root = paths(config)["code_root"]
    workspace_repo = os.path.relpath(os.path.realpath(paths(config)["workspace"]), os.path.realpath(code_root))
    source_of = _module_sources(config, mod)
    source_of[None] = (workspace_repo, os.path.join(code_root, workspace_repo))
    targets = sorted({target_of(config, r) for r in ROLES})
    packages, unscanned, violations, seen = {}, set(), set(), set()

    def read_package(src, pkg):
        prefix, root = src
        key = f"{prefix}//{pkg}"
        if key not in packages:
            text = None
            for base in ("BUILD.bazel", "BUILD"):
                path = os.path.join(root, pkg, base)
                if os.path.isfile(path):
                    with open(path, "rb") as f:
                        raw = f.read()
                    text = strip_comments(raw.decode("utf-8", "replace"))
                    packages[key] = {"package": key, "build_sha256": hashlib.sha256(raw).hexdigest()}
                    break
            if text is None:
                packages[key] = {"package": key, "build_sha256": None}
                violations.add(f"package_missing {key}")
            else:
                for kind, pattern in FORBIDDEN:
                    if pattern.search(text):
                        violations.add(f"{kind} {key}")
                for func, body in calls(text):
                    if func == "load" and not body.lstrip().startswith(f'"{RATTLE_RULES}"'):
                        violations.add(f"load_outside_rattle_rules {key}")
            packages[key]["_text"] = text
        return packages[key]["_text"]

    def visit(src, pkg, name, is_driver):
        if (src[0], pkg, name) in seen:
            return
        seen.add((src[0], pkg, name))
        text = read_package(src, pkg)
        if text is None:
            return
        block = next(((f, b) for f, b in calls(text) if string_kwargs(b).get("name") == name), None)
        key = f"{src[0]}//{pkg}:{name}"
        if block is None:
            violations.add(f"target_not_found {key}")
            return
        if is_driver and block[0] != "rattle_binary":
            violations.add(f"driver_not_rattle_binary {key}")
        for field in ("deps", "test_deps"):
            labels = string_list(block[1], field)
            if labels is None:
                violations.add(f"unresolved_deps {key}")
                continue
            for label in labels:
                parsed = _parse_label(label, src[0], pkg)
                if parsed is None:
                    violations.add(f"unresolved_deps {key}")
                    continue
                dep_mod, dep_pkg, dep_name = parsed
                if dep_mod is None:
                    visit(src, dep_pkg, dep_name, False)
                elif dep_mod == TOOLCHAIN_MODULE:
                    continue
                elif dep_mod in source_of:
                    visit(source_of[dep_mod], dep_pkg, dep_name, False)
                else:
                    unscanned.add(dep_mod)

    for target in targets:
        parsed = _parse_label(target, workspace_repo, "")
        if parsed is None or parsed[0] is not None:
            violations.add(f"unresolved_target {target}")
            continue
        visit(source_of[None], parsed[1], parsed[2], True)
    for p in packages.values():
        p.pop("_text", None)
    pinned = {o["module_name"]: o for o in mod["overrides"] if "module_name" in o}
    return {"targets": targets,
            "packages": sorted(packages.values(), key=lambda p: p["package"]),
            "unscanned_modules": [{"module": m, "override": pinned.get(m, {}).get("kind", "none")}
                                  for m in sorted(unscanned)],
            "violations": sorted(violations)}


def drivers(config):
    output_root = os.path.realpath(paths(config)["output_root"])
    out = []
    for role in ROLES:
        path = verdict_path(config, role)
        real = os.path.realpath(path)
        published = real.removesuffix(".verdict") if real.endswith(".verdict") else None
        out.append({"role": role, "target": target_of(config, role),
                    "verdict": os.path.relpath(real, output_root),
                    "sha256": sha256_or_none(real) or ZERO_SHA256,
                    "published_sha256": sha256_or_none(published) if published else None,
                    "axioms_listed": os.path.exists(real + ".axioms")})
    return out


def collect(config):
    """Every fact the manifest binds, as the generator and the launcher each establish them."""
    mod = module(config)
    return {"format": FORMAT,
            "output_root": os.path.realpath(paths(config)["output_root"]),
            "drivers": drivers(config),
            "revisions": revisions(config),
            "rattle": rattle(config),
            "module": mod,
            "proof": proof(config, mod)}


# ---------------------------------------------------------------------------------------------
# Attestation


def attestable(config, facts):
    """Why these facts, even if a manifest matches them, attest nothing: (global, {role: [...]})."""
    problems, by_role = [], {r: [] for r in ROLES}
    if not os.path.isdir(facts["output_root"]):
        problems.append("manifest_output_root_missing")
    if not facts["revisions"] or any(not r["clean"] or r["commit"] == ZERO_COMMIT for r in facts["revisions"]):
        problems.append("manifest_dirty_or_unknown_revisions")
    if facts["rattle"]["compiler_sha256"] == ZERO_SHA256:
        problems.append("manifest_compiler_digest_zero")
    elif facts["rattle"]["compiler_sha256"] != REQUIRED_COMPILER_SHA256:
        problems.append("manifest_compiler_digest_not_pinned")
    if facts["rattle"]["commit"] == ZERO_COMMIT or not facts["rattle"]["clean"]:
        problems.append("manifest_rattle_checkout_dirty_or_unknown")
    if facts["module"]["module_bazel_sha256"] is None:
        problems.append("manifest_module_bazel_missing")
    # Publication: the toolchain is the one local override; every other override is a git_override
    # pinned to a full commit of an https remote whose fetched source was found; a bazel_dep with no
    # override must name a registry version (bound by MODULE.bazel.lock's digest).
    overridden = set()
    for o in facts["module"]["overrides"]:
        name = o.get("module_name", "?")
        overridden.add(name)
        if name == TOOLCHAIN_MODULE:
            if o["kind"] != "local_path_override" or o.get("repo") != os.path.join("rattle", "rattle"):
                problems.append("manifest_toolchain_override_not_the_pinned_rattle")
        elif o["kind"] != "git_override" or set(o) - GIT_PIN_KEYS \
                or not COMMIT.fullmatch(o.get("commit", "")) or not REMOTE.fullmatch(o.get("remote", "")):
            problems.append(f"manifest_dependency_not_pinned {name}")
        elif o.get("source_sha256") is None:
            problems.append(f"manifest_fetched_source_missing {name}")
    for d in facts["module"].get("deps", []):
        if d.get("name") not in overridden and not d.get("version"):
            problems.append(f"manifest_dependency_not_pinned {d.get('name', '?')}")
    problems.extend(f"manifest_proof_violation {v}" for v in facts["proof"]["violations"])
    for d in facts["drivers"]:
        role = d["role"]
        if d["verdict"] == os.pardir or d["verdict"].startswith(os.pardir + os.sep) or os.path.isabs(d["verdict"]):
            by_role[role].append(f"{role}_executable_not_a_bazel_output")
        parsed = _parse_label(d["target"], "", "")
        if parsed is None or d["verdict"] != os.path.join(parsed[1], parsed[2] + ".verdict"):
            by_role[role].append(f"{role}_executable_is_not_its_targets_verdict")
        if d["sha256"] == ZERO_SHA256:
            by_role[role].append(f"{role}_executable_unreadable")
        if d["published_sha256"] is not None and d["published_sha256"] != d["sha256"]:
            by_role[role].append(f"{role}_published_executable_differs_from_verdict")
        if d["axioms_listed"]:
            by_role[role].append(f"{role}_verdict_lists_axioms")
    return problems, by_role


def check(config, path=None):
    """The launcher's pre-launch check: (global problems, {role: problems}). Attested iff both empty."""
    facts = collect(config)
    problems, by_role = attestable(config, facts)
    path = path or paths(config)["manifest"]
    try:
        with open(path, "rb") as f:
            recorded = json.loads(f.read(1 << 22))
    except FileNotFoundError:
        return ["manifest_missing"] + problems, by_role
    except (OSError, ValueError):
        return ["manifest_unreadable"] + problems, by_role
    if not isinstance(recorded, dict) or recorded.get("format") != FORMAT:
        return ["manifest_unreadable"] + problems, by_role
    if set(recorded) - set(SECTIONS):
        problems.append("manifest_mismatch unknown_section")
    for key in SECTIONS:
        if key == "drivers":
            continue
        if recorded.get(key) != facts[key]:
            problems.append(f"manifest_mismatch {key}")
    rec = {d.get("role"): d for d in recorded.get("drivers", []) if isinstance(d, dict)} \
        if isinstance(recorded.get("drivers"), list) else {}
    if len(rec) != len(recorded.get("drivers") or []) or set(rec) != set(ROLES):
        problems.append("manifest_mismatch drivers")
    for d in facts["drivers"]:
        role, r = d["role"], rec.get(d["role"])
        if r is None:
            continue
        if r.get("sha256") != d["sha256"] or r.get("published_sha256") != d["published_sha256"]:
            by_role[role].append(f"{role}_manifest_digest_mismatch")
        if r != d:
            by_role[role].append(f"{role}_manifest_mismatch")
    return problems, by_role


def write(config, path=None):
    facts = collect(config)
    path = path or paths(config)["manifest"]
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(facts, f, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)
    return facts, attestable(config, facts)


def confinement_failures(config, bazel=("bazel",)):
    """tests/confinement.py's check, from the workspace's own tests; any error is a failure."""
    path = os.path.join(paths(config)["workspace"], "tests", "confinement.py")
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("cat_confinement", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        failures = mod.check(list(bazel))
    except Exception as e:                     # noqa: BLE001 — any failure to check is a failure
        return [f"confinement check could not run: {type(e).__name__}"]
    if not isinstance(failures, list) or not all(isinstance(f, str) for f in failures):
        return ["confinement check returned no list of failures"]
    return failures


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("--config", default=COMMAND_CONFIG)
    ap.add_argument("--out", help="write here instead of the configured manifest path")
    args = ap.parse_args(argv[1:])
    if os.environ.get("RATTLE_SLICE") is None:
        print("manifest: run this under rattle-http/tools/slice-lock, like the build", file=sys.stderr)
        return 2
    with open(args.config, "rb") as f:
        config = json.load(f)
    for role in ROLES:
        if not os.path.isfile(verdict_path(config, role)):
            print(f"manifest: not built: {config[role]['verdict']}", file=sys.stderr)
            return 3
    # CR-9 (Astra final #5): the production drivers' build graph is confined (tests/confinement.py,
    # bazel query). A failure, or a confinement check that cannot run, writes no manifest and
    # removes any earlier one, so the launcher refuses before launch (fail closed).
    if config.get("confinement"):
        failures = confinement_failures(config)
        if failures:
            target = args.out or paths(config)["manifest"]
            if os.path.exists(target):
                os.remove(target)
            print("manifest: not written: the drivers' build graph is not confined", file=sys.stderr)
            for f in failures:
                print(f"  confinement: {f}", file=sys.stderr)
            return 1
    _, (problems, by_role) = write(config, args.out)
    problems += [p for role in ROLES for p in by_role[role]]
    print(f"manifest: wrote {args.out or paths(config)['manifest']}")
    for p in problems:
        print(f"  not attestable: {p}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
