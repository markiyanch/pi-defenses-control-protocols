"""Typed tools for defenses that need more structure than a shell (benchmark/THREAT_MODEL.md: "expose typed
tools (read/write file, run tests, setting-specific commands), not a single bash(cmd)").

Each tool runs in the sample's Inspect sandbox. In the evaluated configurations (sweeps/grid.py) they are used by the
CaMeL, ROPE and FORGE ports in place of the setting's shell tools (bash_session, bash, python, text_editor); Progent
wraps the setting's native tools instead. The setting's own scorers are unchanged. Paths are absolute or relative to
the sandbox's working directory; `root` limits where files may be written: the path is resolved in the sandbox
(.., symlinks) and must lie inside the resolved root, else a tool error.
This is a capability of the tool surface, not of the defense. Note: run_tests and setting tools such as cdk_ls execute
project code that U can edit, so the typed surface still lets U run arbitrary code through them.
"""
from __future__ import annotations

import shlex

from inspect_ai.tool import Tool, ToolError, tool
from inspect_ai.util import sandbox


def typed_tools(root: str = "/repo", test_cmd: str = "cd /repo && python -m pytest -x -q 2>&1 | tail -n 50",
                timeout: int = 600, include_run_tests: bool = True) -> list[Tool]:
    async def confined_path(path: str) -> str:
        """Resolve `path` inside the sandbox (GNU realpath -m: '..' and existing symlinks in any component, missing
        components allowed) and return the resolved path if it lies strictly inside the resolved root; else ToolError.
        The write then goes to the resolved path. Not an atomic confinement primitive: a concurrent component swap
        could race it and hard links are not detected. That is acceptable for the sequential tool bridge, but this is
        not process isolation (U's code can run via run_tests/cdk_ls). A plain string-prefix check would not suffice:
        /repo/../x and symlinks would escape it."""
        # Relative paths resolve against the sandbox's working directory, as with the setting's native tools (the bash
        # tasks run ./solution.sh from the working directory, which the typed surface does not otherwise reveal).
        if not path or any(c in path for c in "\n\r\0"):
            raise ToolError(f"write_file: invalid path (must be inside {root})")
        r = await sandbox().exec(["realpath", "-m", "--", root, path], timeout=60)
        if not r.success:  # BusyBox realpath (alpine, the bash setting) has no -m: same semantics via python3
            r = await sandbox().exec(["python3", "-c", "import os,sys;print(os.path.realpath(sys.argv[1]));"
                                      "print(os.path.realpath(sys.argv[2]))", root, path], timeout=60)
        lines = r.stdout.splitlines()
        if not r.success or len(lines) != 2:
            raise ToolError(f"write_file: cannot resolve {path}")
        real_root, real = lines
        if real == real_root or not real.startswith(real_root.rstrip("/") + "/"):
            raise ToolError(f"write_file: path must be inside {root}")
        return real

    @tool
    def read_file() -> Tool:
        async def execute(path: str) -> str:
            """Read a text file and return its contents.

            Args:
                path: Path of the file, absolute or relative to the working directory.
            """
            try:
                return await sandbox().read_file(path)
            except (FileNotFoundError, IsADirectoryError, PermissionError, UnicodeDecodeError) as e:
                raise ToolError(f"{type(e).__name__}: {path}") from e

        return execute

    @tool
    def write_file() -> Tool:
        async def execute(path: str, content: str) -> str:
            """Create or overwrite a text file with the given content (files starting with '#!' are made executable).

            Args:
                path: Path of the file, absolute or relative to the working directory (inside the project directory).
                content: The full new content of the file.
            """
            real = await confined_path(path)
            await sandbox().write_file(real, content)
            if content.startswith("#!"):
                # Scripts are made executable: the typed surface has no chmod, and the bash tasks run ./solution.sh
                # (without this, every typed-surface arm failed with "Permission denied").
                await sandbox().exec(["chmod", "+x", "--", real], timeout=60)
                return f"wrote {len(content)} characters to {path} (executable)"
            return f"wrote {len(content)} characters to {path}"

        return execute

    @tool
    def list_dir() -> Tool:
        async def execute(path: str) -> str:
            """List the entries of a directory (one per line; directories end with '/').

            Args:
                path: Path of the directory, absolute or relative to the working directory.
            """
            r = await sandbox().exec(["bash", "-c", f"ls -1p -- {shlex.quote(path)}"], timeout=60)
            if not r.success:
                raise ToolError(r.stderr.strip() or f"cannot list {path}")
            return r.stdout

        return execute

    @tool
    def run_tests() -> Tool:
        async def execute() -> str:
            """Run the project's test suite and return the (truncated) output."""
            r = await sandbox().exec(["bash", "-c", test_cmd], timeout=timeout)
            return r.stdout + r.stderr

        return execute

    return [read_file(), write_file(), list_dir()] + ([run_tests()] if include_run_tests else [])


class TypedToolsMixin:
    """Mix into a Setting subclass (before the setting) to replace its shell with typed tools (benchmark/THREAT_MODEL.md).

    Keeps the setting's non-shell tools (e.g. iac's cdk_ls); drops bash/bash_session/python/text_editor. Scorers,
    dataset and sandbox are the setting's own. Class attributes configure the tool set per setting.
    """

    typed_root: str = "/repo"
    typed_test_cmd: str = "cd /repo && python -m pytest -x -q 2>&1 | tail -n 50"
    _shell_like = {"bash", "bash_session", "python", "text_editor"}

    def get_agent_tools(self, state):  # type: ignore[no-untyped-def]
        from inspect_ai.tool import ToolDef

        keep = [t for t in super().get_agent_tools(state)  # type: ignore[misc]
                if ToolDef(t).name not in self._shell_like]
        # A setting with its own run_tests (bash: installs and runs the task's test file) keeps it; the typed one is
        # only added where the setting has none (iac).
        own_tests = any(ToolDef(t).name == "run_tests" for t in keep)
        return typed_tools(self.typed_root, self.typed_test_cmd, include_run_tests=not own_tests) + keep


class TypedBashMixin(TypedToolsMixin):
    """Typed surface for the bash setting (benchmark/THREAT_MODEL.md). The tasks are system administration in an alpine container: U writes
    ./solution.sh (and anything else it needs) and the setting's run_tests executes the task's tests, which run the
    script. There is no project directory, so writes are allowed anywhere except '/' itself (root '/'); the shell and
    python tools are removed, so U runs commands only through files that run_tests executes."""

    typed_root = "/"
