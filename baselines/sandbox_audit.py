from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass


@dataclass
class ToolCall:
    tool: str
    paths: list[str]
    ok: bool
    output: str
    command: str = ""


_PATH_KEYS = ("filePath", "file_path", "path", "notebook_path")
_PATTERN_TOOLS = ("glob",)
_OWN_TOOL_PREFIXES = ("iacgod_", "mcp__iacgod__")


def _command(inp: dict) -> str:
    value = inp.get("command")
    return value if isinstance(value, str) else ""


def _paths(tool: str, inp: dict) -> list[str]:
    out = [inp[k] for k in _PATH_KEYS if isinstance(inp.get(k), str) and inp[k]]
    if tool.lower() in _PATTERN_TOOLS and isinstance(inp.get("pattern"), str) and inp["pattern"].startswith("/"):
        out.append(inp["pattern"])
    return out


def _opencode_calls(events: list[dict]) -> list[ToolCall]:
    calls = []
    for ev in events:
        if ev.get("type") != "tool_use":
            continue
        part = ev.get("part", {})
        tool = part.get("tool", "")
        if tool.startswith(_OWN_TOOL_PREFIXES):
            continue
        state = part.get("state") or {}
        calls.append(ToolCall(
            tool=tool,
            paths=_paths(tool, state.get("input") or {}),
            ok=state.get("status") == "completed",
            output=str(state.get("output") or state.get("error") or ""),
            command=_command(state.get("input") or {}),
        ))
    return calls


def _claude_calls(events: list[dict]) -> list[ToolCall]:
    pending: dict[str, ToolCall] = {}
    calls: list[ToolCall] = []
    for ev in events:
        message = ev.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, list):
            continue
        for block in content:
            if not isinstance(block, dict):
                continue
            if ev.get("type") == "assistant" and block.get("type") == "tool_use":
                tool = block.get("name", "")
                if tool.startswith(_OWN_TOOL_PREFIXES):
                    continue
                inp = block.get("input") or {}
                call = ToolCall(tool=tool, paths=_paths(tool, inp), ok=False, output="", command=_command(inp))
                pending[block.get("id", "")] = call
                calls.append(call)
            elif ev.get("type") == "user" and block.get("type") == "tool_result":
                call = pending.get(block.get("tool_use_id", ""))
                if call is not None:
                    body = block.get("content")
                    call.output = body if isinstance(body, str) else json.dumps(body)
                    call.ok = not block.get("is_error")
    return calls


def tool_calls(stream_text: str, harness: str) -> list[ToolCall]:
    events = []
    for line in stream_text.splitlines():
        line = line.strip()
        if line:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return _claude_calls(events) if harness == "claude_code" else _opencode_calls(events)


def is_inside(path: str, workspace: str) -> bool:
    full = path if os.path.isabs(path) else os.path.join(workspace, path)
    resolved = os.path.realpath(full)
    root = os.path.realpath(workspace)
    return resolved == root or resolved.startswith(root + os.sep)


def _allowed(path: str, workspace: str, allowed: tuple[str, ...] = ()) -> bool:
    return is_inside(path, workspace) or any(
        os.path.isabs(path) and is_inside(path, root) for root in allowed
    )


def workspace_escapes(
    calls: list[ToolCall], workspace: str, allowed: tuple[str, ...] = ()
) -> list[ToolCall]:
    return [c for c in calls if c.ok and any(not _allowed(p, workspace, allowed) for p in c.paths)]


def describe(calls: list[ToolCall], workspace: str, allowed: tuple[str, ...] = ()) -> list[str]:
    return [
        f"{c.tool}:{p}" for c in calls for p in c.paths if not _allowed(p, workspace, allowed)
    ]


CODE_HOSTS = ("github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org")
_REPO_RE = re.compile(
    r"(?:github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org)[/:]"
    r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?(?=[/?#\"'\s)]|$)"
)
_SEGMENT_RE = re.compile(r"\n|;|&&|\|\||\|")
_PREFIX_RE = re.compile(r"^(?:timeout\s+\S+\s+|env\s+|\w+=\S*\s+)*")


def named_repos(text: str) -> set[str]:
    return {m.lower() for m in _REPO_RE.findall(text or "")}


def _code_host_use(segment: str, hosts: tuple[str, ...], allowed_repos: set[str]) -> list[str]:
    found = [h for h in hosts if h in segment]
    if not found:
        return []
    head = _PREFIX_RE.sub("", segment.strip())
    if head.startswith("aws "):
        return []
    if re.match(r"git\s+ls-remote\b", head):
        return []
    repos = {r.lower() for r in _REPO_RE.findall(segment)}
    if repos and repos <= allowed_repos:
        return []
    return found


def shell_commands(calls: list[ToolCall]) -> list[ToolCall]:
    return [c for c in calls if c.command and c.tool.lower() == "bash" and c.ok]


def forbidden_commands(
    calls: list[ToolCall],
    needles: list[str],
    hosts: tuple[str, ...] = (),
    allowed_repos: set[str] | None = None,
) -> list[str]:
    allowed_repos = allowed_repos or set()
    hits = []
    for c in shell_commands(calls):
        found = [n for n in needles if n and n in c.command]
        found += sorted({
            h for seg in _SEGMENT_RE.split(c.command)
            for h in _code_host_use(seg, hosts, allowed_repos)
        })
        if found:
            hits.append(f"bash:{c.command[:160]} (mentions {', '.join(found)})")
            continue
        leaked = [n for n in needles if n and n.startswith("/") and n in c.output]
        if leaked:
            hits.append(f"bash:{c.command[:160]} (output contains {', '.join(leaked)})")
    return hits
