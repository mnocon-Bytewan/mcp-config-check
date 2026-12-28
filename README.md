# mcp-config-check

A small command-line tool that checks MCP server configuration files for common
security mistakes. It works offline, has no dependencies, never starts a server
and never prints secret values.

## Usage

Requires Python 3.10 or newer.

```sh
python mcp_config_check.py examples/bad.json
```

Or install it from the project folder and use it as a command:

```sh
pip install .
mcp-config-check path/to/mcp.json
```

Options: `--json` prints JSON, `--fail-on error` ignores warnings for the exit code.

Supported are JSON files with an `mcpServers` or `servers` object. JSON with
comments is not supported.

## Rules

| Rule | Level | Finds |
|---|---|---|
| `plain-secret` | error | Tokens, keys or passwords in env, headers, arguments or URL |
| `privileged-container` | error | Containers started with `--privileged` |
| `docker-socket` | error | Containers with access to the Docker socket |
| `unpinned-package` | warning | `npx` or `uvx` packages without an exact version |
| `unpinned-image` | warning | Container images without a fixed version |
| `unencrypted-url` | warning | Remote servers without HTTPS |
| `invalid-url` | warning | Server URLs that cannot be parsed |

## Exit codes

`0` no relevant findings, `1` findings, `2` a file could not be checked.

## Limits

The checks are based on patterns, so they can miss problems or report harmless
values. A clean result does not prove that a server is safe.

## Tests

```sh
python -m unittest discover -s tests -t .
```

## License

MIT
