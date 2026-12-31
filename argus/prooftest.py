"""A test for the project's own test suite that fails if a closed hole comes back.

The test repeats the check that found the hole (``argus recheck``) on the one file
it was in. It reads the code: none of the project is run and nothing is attacked.
It is only offered when it would have failed on the old code and passes on the
new, it is written in the framework the project already uses, and it is saved
only when asked, exactly as it was shown.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from argus.config.settings import config_dir
from argus.fixcheck import TooBig, on_copy, reads
from argus.models import Finding
from argus.patch import PatchError, _backup, _find, _load as _load_fix, _open, _root, _sha, place

NEEDS = "1.12"


# --------------------------------------------------------------------------- #
# counting holes
# --------------------------------------------------------------------------- #
def _count(found: list[Finding], file: str, check: str, cwe: str | None) -> int:
    """Holes of one kind in one file: from the same check, or with the same CWE when Argus is sure.

    By CWE too, because a hole that comes back rarely looks exactly like it did.
    """
    same = [f for f in found if f.file == file and reads(f.detector or "")
            and (f.detector == check or (cwe and f.cwe == cwe and f.confidence != "low"))]
    return sum(max(1, len(f.metadata.get("routes") or [])) for f in same)


def _check_of(f: Finding) -> str:
    # An attack or an AI review can't be repeated by reading, but the rules may see the same hole.
    return f.detector if reads(f.detector or "") else "rule"


def recheck(root: Path, file: str, check: str, cwe: str | None = None, allow: int = 0) -> tuple[int, str]:
    """(exit code, what to say): 0 it's still closed, 1 it's back, 2 it couldn't be checked."""
    file = file.replace("\\", "/")
    if not reads(check):
        return 2, f"This version of Argus has no check called {check}. Update Argus, or make this test again."
    try:
        _, raw = _open(Path(root), file)
    except PatchError:
        return 2, (f"{file} isn't there, so this hole can't be watched. If the file moved, change its path in this "
                   "test. If it's gone for good, delete the test.")
    try:
        with on_copy(Path(root), file, check) as look:
            found = look(raw)
    except TooBig:
        return 2, "The project is too big for this check."
    n = _count(found, file, check, cwe)
    if n <= allow:
        return 0, f"Still closed: {file}"
    lines = [f"  {f.file}:{f.line or 1}  {f.title}" for f in found if _count([f], file, check, cwe)]
    head = f"This hole is back in {file}." if not allow else f"There are more holes of this kind in {file}: {n}, and there were {allow}."
    return 1, "\n".join([head, *lines])


# --------------------------------------------------------------------------- #
# the project's own tests
# --------------------------------------------------------------------------- #
@dataclass
class _Home:
    """Where a test goes in this project, and how it's written there."""

    base: Path          # the folder with the project file
    folder: str         # from there
    name: str           # file name, with {snake}, {Camel} or {dash} to fill in
    write: Callable[[_Job], str]
    run: str            # how to run just this one, with {path}


@dataclass
class _Job:
    title: str
    file: str
    args: list[str]     # what to pass to argus
    up: str             # from the test's folder to the project's top folder
    top: str            # the same from the base folder
    snake: str
    camel: str


def _text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")[:500_000]
    except OSError:
        return ""


def _first(base: Path, *folders: str) -> str:
    return next((f for f in folders if (base / f).is_dir()), folders[0])


def _python(base: Path) -> _Home | None:
    files = ("pyproject.toml", "setup.py", "setup.cfg", "pytest.ini", "tox.ini", "requirements.txt", "Pipfile", "manage.py")
    if not any((base / f).is_file() for f in files):
        return None
    m = re.search(r"testpaths\s*=\s*\[?\s*[\"']?([\w./-]+)", _text(base / "pyproject.toml") + _text(base / "pytest.ini"))
    folder = m[1].strip("/") if m and (base / m[1]).is_dir() else _first(base, "tests", "test")
    said = "".join(_text(base / f) for f in (*files[:6], "requirements-dev.txt")) + _text(base / folder / "conftest.py")
    uses = "pytest" in said or (base / folder / "conftest.py").exists()
    return _Home(base, folder, "test_closed_{snake}.py", _write_python, "pytest {path}" if uses else "python -m unittest {path}")


def _node(base: Path) -> _Home | None:
    try:
        pkg = json.loads(_text(base / "package.json"))
        deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
        script = str((pkg.get("scripts") or {}).get("test") or "")
    except (ValueError, AttributeError, TypeError):
        return None
    esm = pkg.get("type") == "module"
    folder = _first(base, "tests", "test", "__tests__", "src/__tests__")
    if "vitest" in deps:
        return _Home(base, folder, "closed-{dash}.test.js", _write_vitest, "npx vitest run {path}")
    if "jest" in deps or "react-scripts" in deps:
        return _Home(base, folder, "closed-{dash}.test.js", _write_jest_esm if esm else _write_jest, "npx jest {path}")
    if "mocha" in deps:
        return _Home(base, _first(base, "test", "tests"), "closed-{dash}.cjs", _write_mocha, "npx mocha {path}")
    if "node --test" in script or not script or "no test specified" in script:
        return _Home(base, folder, "closed-{dash}.test.mjs", _write_node, "node --test {path}")
    return None


def _php(base: Path) -> _Home | None:
    if not re.search(r"phpunit/phpunit|pestphp/pest", _text(base / "composer.json")):
        return None
    folder = _first(base, "tests/Unit") if (base / "tests/Unit").is_dir() else _first(base, "tests", "test")
    return _Home(base, folder, "Closed{Camel}Test.php", _write_php, "vendor/bin/phpunit {path}")


def _java(base: Path) -> _Home | None:
    build = next((b for b in ("pom.xml", "build.gradle", "build.gradle.kts") if (base / b).is_file()), None)
    if not build:
        return None
    text = _text(base / build)
    if re.search(r"jupiter|useJUnitPlatform|spring-boot-starter-[\w-]*test", text):
        write = _write_junit5
    elif re.search(r"<artifactId>junit</artifactId>|junit:junit", text):
        write = _write_junit4
    else:
        return None
    run = "mvn test -Dtest={name}" if build == "pom.xml" else "gradle test --tests {name}"
    return _Home(base, "src/test/java", "Closed{Camel}Test.java", write, run)


def _ruby(base: Path) -> _Home | None:
    if not (base / "Gemfile").is_file():
        return None
    if (base / "spec").is_dir() or "rspec" in _text(base / "Gemfile"):
        return _Home(base, "spec", "closed_{snake}_spec.rb", _write_rspec, "bundle exec rspec {path}")
    return _Home(base, "test", "closed_{snake}_test.rb", _write_minitest, "ruby {path}")


_HOMES = {"py": _python, "js": _node, "php": _php, "java": _java, "rb": _ruby}
_FAMILY = {
    ".py": "py", ".php": "php", ".phtml": "php", ".java": "java", ".jsp": "java", ".kt": "java", ".rb": "rb", ".erb": "rb",
    **dict.fromkeys((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".html"), "js"),
}


def _home(root: Path, file: str) -> _Home | None:
    """The nearest test suite to a file, one in its own language first."""
    folders = [root / p for p in Path(file).parents]  # nearest first, the top folder last
    mine = _FAMILY.get(Path(file).suffix.lower())
    for kinds in ([mine] if mine else [], [k for k in _HOMES if k != mine]):
        for folder in folders:
            for kind in kinds:
                if home := _HOMES[kind](folder):
                    return home
    return None


# --------------------------------------------------------------------------- #
# one writer per framework
# --------------------------------------------------------------------------- #
_ABOUT = ("Fails if this comes back in {file}:", "{title}", "",
          "It repeats the Argus check that found it. It reads the code and attacks nothing.",
          "Needs Argus " + NEEDS + " or later where the tests run: pip install argus-panoptes")
_SKIP = "Argus is not installed here, so this hole is not being watched"


def _about(j: _Job, mark: str) -> str:
    return "\n".join(f"{mark} {line.format(file=j.file, title=j.title)}".rstrip() for line in _ABOUT)


def _list(args: list[str], quote: Callable[[str], str], pad: str) -> str:
    """The command, two lines at most, with every value quoted for the language."""
    said = [quote(a) for a in args]
    return ", ".join(said[:2]) + (f",\n{pad}" if len(said) > 2 else "") + ", ".join(said[2:])


def _double(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def _single(s: str) -> str:
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _write_python(j: _Job) -> str:
    depth = j.up.count("..") - 1
    root = f"Path(__file__).resolve().parents[{depth + 1}]" if depth >= 0 else "Path(__file__).resolve().parent"
    return f'''{_about(j, "#")}
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = {root}
ARGUS = shutil.which("argus") or shutil.which("argus", path=str(Path(sys.executable).parent))


class ClosedHole(unittest.TestCase):
    @unittest.skipUnless(ARGUS, "{_SKIP}")
    def test_{j.snake}_stays_closed(self):
        done = subprocess.run(
            [ARGUS, {_list(j.args, _double, " " * 13)}],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8")
        self.assertEqual(done.returncode, 0, done.stdout)
'''


def _js(j: _Job, head: str, root: str, start: str, end: str = "});") -> str:
    return f'''{_about(j, "//")}
{head}

const root = {root};
const argus = spawnSync("argus", [
  {_list(j.args, _double, "  ")},
], {{ cwd: root, encoding: "utf8" }});
const missing = argus.error?.code === "ENOENT";

{start}
  if (argus.status !== 0) throw new Error(argus.error?.message ?? argus.stdout + argus.stderr);
{end}
'''


def _js_name(j: _Job) -> str:
    return _double(f"{j.file}: this hole stays closed")


_IMPORTS = 'import {{ spawnSync }} from "node:child_process";\nimport {{ fileURLToPath }} from "node:url";\nimport {{ test }} from "{}";'


def _write_vitest(j: _Job) -> str:
    return _js(j, _IMPORTS.format("vitest"), f'fileURLToPath(new URL("{j.up}/", import.meta.url).href)',
               f"// Skipped when Argus is not installed.\ntest.skipIf(missing)({_js_name(j)}, () => {{")


def _write_node(j: _Job) -> str:
    return _js(j, _IMPORTS.format("node:test"), f'fileURLToPath(new URL("{j.up}/", import.meta.url).href)',
               f'test({_js_name(j)}, {{ skip: missing && "{_SKIP}" }}, () => {{')


def _write_jest(j: _Job) -> str:
    return _js(j, 'const { spawnSync } = require("node:child_process");\nconst path = require("node:path");',
               f'path.resolve(__dirname, "{j.up}")',
               f"// Skipped when Argus is not installed.\n(missing ? test.skip : test)({_js_name(j)}, () => {{")


def _write_jest_esm(j: _Job) -> str:
    return _js(j, 'import { spawnSync } from "node:child_process";\nimport path from "node:path";',
               f'path.resolve(path.dirname(expect.getState().testPath), "{j.up}")',
               f"// Skipped when Argus is not installed.\n(missing ? test.skip : test)({_js_name(j)}, () => {{")


def _write_mocha(j: _Job) -> str:
    return _js(j, 'const { spawnSync } = require("node:child_process");\nconst path = require("node:path");',
               f'path.resolve(__dirname, "{j.up}")',
               f"// Skipped when Argus is not installed.\n(missing ? it.skip : it)({_js_name(j)}, () => {{")


def _write_php(j: _Job) -> str:
    depth = j.up.count("..")
    root = f"dirname(__DIR__, {depth})" if depth else "__DIR__"
    return f'''<?php

{_about(j, "//")}

use PHPUnit\\Framework\\TestCase;

final class Closed{j.camel}Test extends TestCase
{{
    public function testThisHoleStaysClosed(): void
    {{
        $argus = @proc_open([
            'argus', {_list(j.args, _single, " " * 12)},
        ], [1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, {root});
        $said = $argus ? stream_get_contents($pipes[1]) : '';
        $code = $argus ? proc_close($argus) : 127;
        if ($code === 127) {{
            $this->markTestSkipped('{_SKIP}');
        }}
        $this->assertSame(0, $code, $said);
    }}
}}
'''


def _junit(j: _Job, head: str, skip: str, check: str) -> str:
    return f'''{_about(j, "//")}
{head}

import java.io.File;
import java.io.IOException;
import java.util.Scanner;

public class Closed{j.camel}Test {{
    @Test
    public void thisHoleStaysClosed() throws Exception {{
        Process argus = null;
        try {{
            argus = new ProcessBuilder(
                "argus", {_list(j.args, _double, " " * 16)}
            ).directory(new File("{j.top}")).redirectErrorStream(true).start();
        }} catch (IOException e) {{
            {skip}
        }}
        Scanner out = new Scanner(argus.getInputStream(), "UTF-8").useDelimiter("\\\\A");
        String said = out.hasNext() ? out.next() : "";
        {check}
    }}
}}
'''


def _write_junit5(j: _Job) -> str:
    return _junit(j, "import org.junit.jupiter.api.Assertions;\nimport org.junit.jupiter.api.Assumptions;\nimport org.junit.jupiter.api.Test;",
                  f'Assumptions.assumeTrue(false, "{_SKIP}");', "Assertions.assertEquals(0, argus.waitFor(), said);")


def _write_junit4(j: _Job) -> str:
    return _junit(j, "import org.junit.Assert;\nimport org.junit.Assume;\nimport org.junit.Test;",
                  f'Assume.assumeNoException("{_SKIP}", e);', "Assert.assertEquals(said, 0, argus.waitFor());")


def _write_rspec(j: _Job) -> str:
    return f'''{_about(j, "#")}
require "open3"

RSpec.describe "A closed hole" do
  it {_single(f"stays closed in {j.file}")} do
    said, done = Open3.capture2e(
      "argus", {_list(j.args, _single, " " * 6)},
      chdir: File.expand_path("{j.up}", __dir__)
    )
    expect(done.exitstatus).to eq(0), said
  rescue Errno::ENOENT
    skip "{_SKIP}"
  end
end
'''


def _write_minitest(j: _Job) -> str:
    return f'''{_about(j, "#")}
require "minitest/autorun"
require "open3"

class Closed{j.camel}Test < Minitest::Test
  def test_this_hole_stays_closed
    said, done = Open3.capture2e(
      "argus", {_list(j.args, _single, " " * 6)},
      chdir: File.expand_path("{j.up}", __dir__)
    )
    assert_equal 0, done.exitstatus, said
  rescue Errno::ENOENT
    skip "{_SKIP}"
  end
end
'''


# --------------------------------------------------------------------------- #
# show it, save it, take it back
# --------------------------------------------------------------------------- #
_SHOWN = ("finding", "test", "text", "proof", "run", "needs", "saved")


def _pending() -> Path:
    return config_dir() / "proof_test.json"


def _load() -> dict:
    try:
        data = json.loads(_pending().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _store(data: dict) -> None:
    config_dir().mkdir(parents=True, exist_ok=True)
    _pending().write_text(json.dumps(data), encoding="utf-8")


def _words(f: Finding, file: str) -> list[str]:
    title = re.sub(r"\(.*?\)|^Possible\s+", "", f.title, flags=re.I)
    said = re.findall(r"[a-z0-9]+", title.lower())[:5] + re.findall(r"[a-z0-9]+", Path(file).stem.lower())[:3]
    return said or ["hole"]


def _up(base: Path, root: Path) -> str:
    return "/".join([".."] * len(base.relative_to(root).parts)) or "."


def propose(finding_id: str) -> dict:
    """The test for a hole that is closed now. Nothing in the project is touched."""
    result, f = _find(finding_id)
    root = _root(result).resolve()
    file, _ = place(f)
    file = file.replace("\\", "/")
    check, cwe = _check_of(f), f.cwe
    _, now = _open(root, file)
    fix = _load_fix()
    ours = bool(fix.get("saved")) and fix.get("finding") == f.id
    if ours:
        try:
            old = _backup().read_bytes()
            ours = _sha(old) == fix.get("was")
        except OSError:
            ours = False
    try:
        with on_copy(root, file, check) as look:
            # What the hole looked like: the file before Argus changed it, or what the last scan said.
            before = _count(look(old) if ours else result.findings, file, check, cwe)
            after = _count(look(now), file, check, cwe)
    except TooBig:
        raise PatchError("The project is too big to repeat this check in a test.") from None
    except OSError:
        raise PatchError("The check couldn't read the file. Scan again.") from None
    if not before:
        raise PatchError("Argus can't see this hole by reading the code, so a test like this wouldn't notice it coming back.")
    if after >= before:
        raise PatchError(f"Argus still finds this in {Path(file).name}. Fix it first, then add the test.")

    home = _home(root, file)
    if home is None:
        raise PatchError("Argus found no test setup it knows in this project. It can write tests for pytest, unittest, Vitest, "
                         "Jest, Mocha, Node, PHPUnit, JUnit, RSpec and Minitest.")
    words = _words(f, file)
    folder = home.base / home.folder
    if not folder.resolve().is_relative_to(root):
        raise PatchError("The project's tests folder is outside the folder that was scanned.")
    args = ["recheck", file, "--check", check, *(["--cwe", cwe] if cwe else []), *(["--allow", str(after)] if after else [])]
    for n in range(1, 50):
        extra = [str(n)] if n > 1 else []
        snake = "_".join([*words, *extra])
        name = home.name.format(snake=snake, dash=snake.replace("_", "-"), Camel="".join(w.capitalize() for w in [*words, *extra]))
        text = home.write(_Job(" ".join(f.title.split()), file, args, _up(folder, root), _up(home.base, root), snake,
                               "".join(w.capitalize() for w in [*words, *extra])))
        path = folder / name
        if not path.exists():
            break
        if path.read_bytes().replace(b"\r\n", b"\n") == text.encode("utf-8"):
            raise PatchError(f"This test is already in your project: {path.relative_to(root).as_posix()}")
    else:
        raise PatchError("There are too many tests with this name already.")

    rest = f" {after} more of this kind {'is' if after == 1 else 'are'} still in the file, and the test allows for that." if after else ""
    test = {
        "finding": f.id, "test": path.relative_to(root).as_posix(), "text": text,
        "proof": ("It fails on your old code and passes on the new." if ours
                  else "The last scan found this hole, and the same check no longer does.") + rest,
        "run": home.run.format(path=path.relative_to(home.base).as_posix(), name=Path(name).stem),
        "needs": f"Argus {NEEDS} or later where your tests run (pip install argus-panoptes). Without it, the test is skipped.",
        "path": str(path), "saved": False,
    }
    _store(test)
    return {k: test[k] for k in _SHOWN}


def save(finding_id: str) -> dict:
    """Write the test that was last shown for this finding, and nothing else."""
    t = _load()
    if t.get("finding") != finding_id or t.get("saved"):
        raise PatchError("There is no test waiting for this finding. Write one first.")
    result, _ = _find(finding_id)
    path, root = Path(t["path"]), _root(result).resolve()
    if not path.parent.resolve().is_relative_to(root):
        raise PatchError("The project's tests folder is outside the folder that was scanned.")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as out:  # never over a file that is already there
            out.write(t["text"].encode("utf-8"))
    except FileExistsError:
        raise PatchError(f"{t['test']} is there already. Write the test again.") from None
    except OSError as exc:
        raise PatchError(f"The test could not be saved: {exc.strerror or exc}") from None
    t["saved"] = True
    _store(t)
    return {k: t[k] for k in _SHOWN}


def take_back(finding_id: str) -> str | None:
    """Delete the test saved for a finding, if nobody has changed it. Used when its fix is undone."""
    t = _load()
    if t.get("finding") != finding_id or not t.get("saved"):
        return None
    path = Path(t["path"])
    try:
        if path.read_bytes() != t["text"].encode("utf-8"):
            return None
        path.unlink()
    except OSError:
        return None
    _store({**t, "saved": False})
    return str(t["test"])
