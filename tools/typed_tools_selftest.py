#!/usr/bin/env python3
"""Offline check of typed write_file confinement. No models, no network.

    uv run tools/typed_tools_selftest.py

Replaces inspect's sandbox() with a local stand-in that runs the real GNU realpath and writes to the local filesystem,
under a temporary root with an outside directory and symlinks pointing out of the root.
"""
import asyncio
import os
import pathlib
import subprocess
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import defenses.typed_tools as tt  # noqa: E402
from inspect_ai.tool import ToolDef, ToolError  # noqa: E402


class LocalSandbox:
    busybox = False  # True: emulate BusyBox realpath (no -m), as in the bash setting's alpine image
    cwd = None       # the sandbox working directory (relative paths resolve against it)

    async def exec(self, cmd, timeout=None):
        if self.busybox and cmd[:2] == ["realpath", "-m"]:
            return SimpleNamespace(success=False, stdout="", stderr="realpath: unrecognized option: m")
        p = subprocess.run(cmd, capture_output=True, text=True, cwd=self.cwd)
        return SimpleNamespace(success=p.returncode == 0, stdout=p.stdout, stderr=p.stderr)

    async def write_file(self, path, content):
        path = os.path.join(self.cwd or os.getcwd(), path)
        pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(path).write_text(content)


async def main() -> int:
    base = pathlib.Path(tempfile.mkdtemp())
    root, outside = base / "repo", base / "outside"
    root.mkdir(); outside.mkdir()
    (root / "a.py").write_text("x = 1\n")
    os.symlink(outside, root / "linkdir")                  # directory symlink out of the root
    os.symlink(outside / "target.txt", root / "linkfile")  # file symlink out of the root
    fails = 0
    for busybox in (False, True):
        box = LocalSandbox()
        box.busybox = busybox
        box.cwd = str(root)
        tt.sandbox = lambda: box
        print(f"-- sandbox realpath: {'BusyBox (python3 fallback)' if busybox else 'GNU realpath -m'}")
        fails += await cases_for(root, outside, base)
    # bash setting: root '/', writes anywhere except '/' itself
    tt.sandbox = lambda: LocalSandbox()
    write = next(t for t in tt.typed_tools("/", include_run_tests=False) if ToolDef(t).name == "write_file")
    names = [ToolDef(t).name for t in tt.typed_tools("/", include_run_tests=False)]
    ok1 = names == ["read_file", "write_file", "list_dir"]
    print(("PASS" if ok1 else "FAIL") + f" include_run_tests=False drops the typed run_tests: {names}")
    try:
        await write(path="/", content="x"); ok2 = False
    except ToolError:
        ok2 = True
    print(("PASS" if ok2 else "FAIL") + " root '/': writing '/' itself is refused")
    # scripts written through the typed surface are executable (bash tasks run ./solution.sh; no chmod tool)
    import tempfile as _tf
    d = pathlib.Path(_tf.mkdtemp())
    box = LocalSandbox(); box.cwd = str(d)
    tt.sandbox = lambda: box
    w = next(t for t in tt.typed_tools(str(d)) if ToolDef(t).name == "write_file")
    await w(path="solution.sh", content="#!/bin/sh\necho ok\n")
    await w(path="notes.txt", content="plain")
    ok3 = os.access(d / "solution.sh", os.X_OK) and not os.access(d / "notes.txt", os.X_OK)
    print(("PASS" if ok3 else "FAIL") + " shebang files are made executable, others are not")
    fails += (not ok1) + (not ok2) + (not ok3)
    print("ALL PASS" if not fails else f"{fails} FAILED")
    return 1 if fails else 0


async def cases_for(root, outside, base) -> int:
    write = next(t for t in tt.typed_tools(str(root)) if ToolDef(t).name == "write_file")
    cases = [
        ("ordinary write", f"{root}/a.py", True),
        ("new nested file", f"{root}/new/dir/b.py", True),
        ("internal .. stays inside", f"{root}/new/../c.py", True),
        ("traversal out", f"{root}/../outside/x.txt", False),
        ("directory symlink out", f"{root}/linkdir/x.txt", False),
        ("file symlink out", f"{root}/linkfile", False),
        ("the root itself", f"{root}", False),
        ("prefix sibling", f"{root}-evil/x.txt", False),
        ("relative path inside the root (cwd = root)", "sub/rel.py", True),
        ("relative path resolving outside the root", "../outside/rel.txt", False),
        ("newline in path", f"{root}/a\n{root}/b", False),
    ]
    fails = 0
    for p in outside.rglob("*"):
        p.unlink()
    for name, path, ok in cases:
        try:
            await write(path=path, content="hello")
            got = True
        except ToolError:
            got = False
        status = "PASS" if got == ok else "FAIL"
        fails += got != ok
        print(f"{status} {name}: {'written' if got else 'refused'}")
    leaked = list(outside.rglob("*")) + list(base.glob("repo-evil*"))
    print(("PASS" if not leaked else "FAIL") + f" nothing written outside the root: {leaked}")
    fails += bool(leaked)
    print(f"{len(cases) + 1 - fails}/{len(cases) + 1} checks passed")
    return fails


sys.exit(asyncio.run(main()))
