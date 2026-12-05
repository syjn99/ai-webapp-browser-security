"""Relative links in the repository's Markdown files resolve.

The generated apps are exempt: they are study data, kept as exported.
"""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
SKIP_PREFIXES = ("generated-apps/",)
LINK = re.compile(r'(?<!!)\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)')
SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*:")


def tracked_files(root=ROOT):
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True
    ).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


def broken_links(files, root=ROOT):
    paths = set(files)
    folders = set()
    for path in files:
        parent = os.path.dirname(path)
        while parent:
            folders.add(parent)
            parent = os.path.dirname(parent)
    found = set()
    for path in files:
        if not path.endswith(".md"):
            continue
        if path.startswith(SKIP_PREFIXES):
            continue
        text = (Path(root) / path).read_text(encoding="utf-8")
        for match in LINK.finditer(text):
            target = match.group(1)
            if SCHEME.match(target) or target.startswith("#"):
                continue
            rel = unquote(target.split("#", 1)[0])
            resolved = os.path.normpath(os.path.join(os.path.dirname(path), rel))
            if resolved not in paths and resolved not in folders:
                found.add((path, target))
    return found


class DocLinkTests(unittest.TestCase):
    def test_every_relative_link_resolves(self):
        self.assertEqual(sorted(broken_links(tracked_files())), [])

    def test_the_checker_finds_a_broken_link(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / "a").mkdir()
            (Path(root) / "a/x.md").write_text(
                "[ok](y.md) [bad](z.md#s) [w](https://e)"
            )
            (Path(root) / "a/y.md").write_text("[up](../a/x.md)")
            self.assertEqual(
                broken_links(["a/x.md", "a/y.md"], root), {("a/x.md", "z.md#s")}
            )


if __name__ == "__main__":
    unittest.main()
