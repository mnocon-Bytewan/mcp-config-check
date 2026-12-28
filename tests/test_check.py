import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from mcp_config_check import check_config, main

EXAMPLES = Path(__file__).parent.parent / "examples"


def rules(**server):
    return [f.rule for f in check_config({"mcpServers": {"demo": server}})]


class CheckTests(unittest.TestCase):
    def test_npx(self):
        for args, expected in [
            (["-y", "@scope/pkg"], ["unpinned-package"]),
            (["-y", "@scope/pkg@latest"], ["unpinned-package"]),
            (["-y", "pkg@^1.2.3"], ["unpinned-package"]),
            (["-y", "@scope/pkg@1.2.3"], []),
            (["--package=pkg@1.2.3", "run-me"], []),
            (["-y", "./local"], []),
        ]:
            with self.subTest(args=args):
                self.assertEqual(rules(command="npx", args=args), expected)

    def test_windows_wrapper(self):
        self.assertEqual(rules(command="cmd", args=["/c", "npx", "-y", "pkg"]), ["unpinned-package"])
        self.assertEqual(rules(command="C:\\node\\npx.cmd", args=["pkg@1.0.0"]), [])

    def test_uvx(self):
        self.assertEqual(rules(command="uvx", args=["tool"]), ["unpinned-package"])
        self.assertEqual(rules(command="uvx", args=["tool@1.2.0"]), [])
        self.assertEqual(rules(command="uvx", args=["--from", "tool==1.2.0", "tool"]), [])

    def test_docker_images(self):
        for image, expected in [
            ("example/server", ["unpinned-image"]),
            ("registry:5000/server", ["unpinned-image"]),
            ("example/server:latest", ["unpinned-image"]),
            ("example/server:1.4.0", []),
            ("example/server@sha256:abc", []),
        ]:
            with self.subTest(image=image):
                self.assertEqual(rules(command="docker", args=["run", "-i", "--rm", "-e", "TOKEN", image]), expected)

    def test_docker_privileges(self):
        args = ["run", "--privileged", "-v", "/var/run/docker.sock:/var/run/docker.sock", "a:1.0"]
        self.assertEqual(rules(command="docker", args=args), ["privileged-container", "docker-socket"])

    def test_secrets(self):
        self.assertEqual(rules(env={"API_KEY": "abc"}), ["plain-secret"])
        self.assertEqual(rules(env={"API_KEY": "${API_KEY}", "TOKEN": ""}), [])
        self.assertEqual(rules(env={"MAX_TOKENS": "4000"}), [])
        self.assertEqual(rules(headers={"Authorization": "Bearer abc"}), ["plain-secret"])
        self.assertEqual(rules(headers={"Authorization": "Bearer ${TOKEN}"}), [])
        self.assertEqual(rules(command="node", args=["--token", "abc"]), ["plain-secret"])
        self.assertEqual(rules(command="node", args=["--token", "$TOKEN"]), [])

    def test_urls(self):
        self.assertEqual(rules(url="http://example.com/mcp"), ["unencrypted-url"])
        self.assertEqual(rules(url="http://localhost:3000/mcp"), [])
        self.assertEqual(rules(url="https://example.com/mcp?api_key=abc"), ["plain-secret"])

    def test_unknown_format(self):
        for data in ([], {}, {"mcpServers": {"demo": "text"}}):
            with self.subTest(data=data), self.assertRaises(ValueError):
                check_config(data)


class CommandLineTests(unittest.TestCase):
    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([str(a) for a in args])
        return code, out.getvalue() + err.getvalue()

    def test_examples(self):
        self.assertEqual(self.run_main(EXAMPLES / "good.json")[0], 0)
        code, output = self.run_main(EXAMPLES / "bad.json", "--json")
        self.assertEqual(code, 1)
        self.assertEqual(len(json.loads(output)), 5)

    def test_secret_is_never_printed(self):
        secret = "ghp_" + "a" * 36
        server = {"command": "node", "args": [secret, "--token", secret, "KEY=" + secret],
                  "env": {"X": secret}, "url": "https://e.com/?token=" + secret}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "c.json"
            path.write_text(json.dumps({"mcpServers": {"demo": server}}), encoding="utf-8")
            code, output = self.run_main(path)
        self.assertEqual(code, 1)
        self.assertNotIn(secret, output)

    def test_fail_on_and_missing_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "c.json"
            path.write_text('{"mcpServers": {"a": {"command": "npx", "args": ["pkg"]}}}', encoding="utf-8")
            self.assertEqual(self.run_main(path)[0], 1)
            self.assertEqual(self.run_main(path, "--fail-on", "error")[0], 0)
            self.assertEqual(self.run_main(Path(folder) / "missing.json")[0], 2)


if __name__ == "__main__":
    unittest.main()
