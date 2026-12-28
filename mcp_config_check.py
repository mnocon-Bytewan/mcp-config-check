#!/usr/bin/env python3
"""Check MCP server configuration files for common security mistakes.

Reads JSON files with an "mcpServers" (or "servers") object. Works offline,
never starts a server and never prints secret values.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

__version__ = "0.1.0"

LEVELS = {"warning": 1, "error": 2}
SECRET_NAME = re.compile(
    r"(^|[_\-.])(token|secret|password|passwd|pat|api[_\-]?key|access[_\-]?key|"
    r"private[_\-]?key|authorization|credentials?)$",
    re.IGNORECASE,
)
SECRET_VALUE = re.compile(
    r"(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_\-]{20,}|"
    r"xox[abprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16})"
)
PLACEHOLDER = re.compile(
    r"^((bearer|basic|token)\s+)?(\$\{[^}]+\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%|<[^>]+>)?$",
    re.IGNORECASE,
)
EXACT_VERSION = re.compile(r"^v?\d+\.\d+(\.\d+)*([.\-+]?[0-9A-Za-z][0-9A-Za-z.\-+]*)?$")
MOVING_TAGS = {"latest", "main", "master", "edge", "nightly", "dev", "stable"}
DOCKER_SWITCHES = {
    "-i", "-t", "-d", "-P", "-it", "-ti", "--interactive", "--tty", "--detach", "--rm",
    "--init", "--privileged", "--read-only", "--publish-all", "--no-healthcheck",
}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass(frozen=True)
class Finding:
    level: str
    rule: str
    server: str
    message: str


def is_plain_secret(name: str, value: object) -> bool:
    """Return True if a value looks like a secret written in plain text."""
    if not isinstance(value, str) or PLACEHOLDER.match(value.strip()):
        return False
    return bool(SECRET_NAME.search(name) or SECRET_VALUE.search(value))


def normalise_command(command: str, args: list[str]) -> tuple[str, list[str]]:
    """Reduce paths and Windows wrappers to a plain command name."""
    name = re.split(r"[\\/]", command)[-1].lower()
    name = re.sub(r"\.(exe|cmd|bat)$", "", name)
    if name == "cmd" and len(args) >= 2 and args[0].lower() == "/c":
        return normalise_command(args[1], args[2:])
    return name, args


def find_package(args: list[str], options: tuple[str, ...]) -> str | None:
    """Return the package that npx or uvx would install."""
    for index, arg in enumerate(args):
        if arg in options:
            return args[index + 1] if index + 1 < len(args) else None
        for option in options:
            if option.startswith("--") and arg.startswith(option + "="):
                return arg.split("=", 1)[1]
        if not arg.startswith("-"):
            return arg
    return None


def is_pinned(package: str, runner: str) -> bool:
    if package.startswith((".", "/")):
        return True  # local path, nothing is downloaded by name
    if runner == "uvx" and "==" in package:
        version = package.split("==", 1)[1]
    else:
        version = package[1:].partition("@")[2]
    return bool(EXACT_VERSION.match(version))


def find_image(args: list[str]) -> str | None:
    """Return the image name of a "docker run" call."""
    if "run" not in args:
        return None
    index = args.index("run") + 1
    while index < len(args):
        arg = args[index]
        if not arg.startswith("-"):
            return arg
        index += 1 if arg in DOCKER_SWITCHES or "=" in arg else 2
    return None


def check_args(server: str, args: list[str]) -> list[Finding]:
    findings = []
    for index, arg in enumerate(args):
        name, separator, value = arg.partition("=")
        if not separator and arg.startswith("--") and index + 1 < len(args):
            value = args[index + 1]
            if value.startswith("-"):
                continue
        if is_plain_secret(name, value) or SECRET_VALUE.search(arg):
            shown = "argument" if SECRET_VALUE.search(name) else name
            findings.append(Finding(
                "error", "plain-secret", server,
                f"Argument {index + 1} ({shown}) contains a secret in plain text.",
            ))
    return findings


def check_server(server: str, config: dict) -> list[Finding]:
    findings: list[Finding] = []

    def add(level: str, rule: str, message: str) -> None:
        findings.append(Finding(level, rule, server, message))

    for section in ("env", "headers"):
        values = config.get(section)
        if isinstance(values, dict):
            for name, value in values.items():
                if is_plain_secret(name, value):
                    add("error", "plain-secret", f"{section}.{name} contains a secret in plain text.")

    raw_args = config.get("args")
    args = [str(arg) for arg in raw_args] if isinstance(raw_args, list) else []
    findings.extend(check_args(server, args))

    command = config.get("command")
    if isinstance(command, str) and command:
        name, args = normalise_command(command, args)
        if name in ("npx", "uvx"):
            options = ("-p", "--package") if name == "npx" else ("--from",)
            package = find_package(args, options)
            if package and not is_pinned(package, name):
                add("warning", "unpinned-package", f"{name} package '{package}' has no exact version.")
        elif name in ("docker", "podman"):
            image = find_image(args)
            if image and "@sha256:" not in image:
                tag = image.rsplit("/", 1)[-1].partition(":")[2]
                if not tag or tag.lower() in MOVING_TAGS:
                    add("warning", "unpinned-image", f"Image '{image}' has no fixed version.")
            if "--privileged" in args or "--privileged=true" in args:
                add("error", "privileged-container", "Container runs with full host privileges.")
            if any("docker.sock" in arg for arg in args):
                add("error", "docker-socket", "Container can control Docker on the host.")

    url = config.get("url")
    if isinstance(url, str) and url:
        try:
            parts = urlsplit(url)
            host, password = parts.hostname, parts.password
        except ValueError:
            add("warning", "invalid-url", "The server URL is not valid.")
        else:
            if parts.scheme == "http" and host not in LOCAL_HOSTS:
                add("warning", "unencrypted-url", f"Connection to '{host}' does not use HTTPS.")
            query = parse_qsl(parts.query)
            if (password and not PLACEHOLDER.match(password)) or any(
                is_plain_secret(name, value) for name, value in query
            ):
                add("error", "plain-secret", "The server URL contains a secret in plain text.")
    return findings


def check_config(data: object) -> list[Finding]:
    """Check a parsed configuration. Raises ValueError for unknown formats."""
    servers = None
    if isinstance(data, dict):
        servers = data.get("mcpServers", data.get("servers"))
    if not isinstance(servers, dict):
        raise ValueError('no "mcpServers" or "servers" object found')
    findings: list[Finding] = []
    for name, config in servers.items():
        if not isinstance(config, dict):
            raise ValueError(f"server '{name}' is not an object")
        findings.extend(check_server(name, config))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-config-check", description="Check MCP configuration files for common security mistakes.")
    parser.add_argument("files", nargs="+", type=Path, help="JSON configuration files")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument("--fail-on", choices=("warning", "error"), default="warning", help="lowest level that causes exit code 1 (default: warning)")
    parser.add_argument("--version", action="version", version=__version__)
    options = parser.parse_args(argv)

    results, failed = [], False
    for path in options.files:
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            results.extend((path, finding) for finding in check_config(data))
        except (OSError, ValueError) as error:
            print(f"{path}: cannot check file: {error}", file=sys.stderr)
            failed = True

    if options.json:
        print(json.dumps([{"file": str(path), **asdict(f)} for path, f in results], indent=2))
    else:
        for path, f in results:
            print(f"{f.level.upper():7} {path} [{f.server}] {f.rule}: {f.message}")
        if not results and not failed:
            print("No problems found.")
    if failed:
        return 2
    return int(any(LEVELS[f.level] >= LEVELS[options.fail_on] for _, f in results))


if __name__ == "__main__":
    sys.exit(main())
