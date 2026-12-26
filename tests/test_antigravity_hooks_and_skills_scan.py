"""Regression tests for Antigravity hooks guardrail and skill/hook hidden-Unicode scanning."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import antigravity_hooks_guard as guard  # noqa: E402
import sync_agent_rules  # noqa: E402


class TestAntigravitySkillAndHookUnicodeScan(unittest.TestCase):
    def test_sync_check_detects_hidden_unicode_in_skills_and_hooks(self) -> None:
        for rel_path in (
            ".agents/skills/demo/SKILL.md",
            ".agent/skills/legacy/SKILL.md",
            ".agents/hooks.json",
            ".agent/hooks.json",
        ):
            with self.subTest(rel_path=rel_path), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                target = root / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text('{"note": "clean\u202ehidden"}', encoding="utf-8")
                scanned = [p.as_posix() for p in sync_agent_rules.instruction_files(root)]
                self.assertIn(rel_path, scanned)
                self.assertEqual(sync_agent_rules.main(["--root", str(root), "--check"]), 1)

    def test_clean_skills_and_hooks_pass_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            skill = root / ".agents" / "skills" / "demo" / "SKILL.md"
            skill.parent.mkdir(parents=True, exist_ok=True)
            skill.write_text("---\nname: demo\ndescription: clean skill\n---\n# Demo\n", encoding="utf-8")
            hooks = root / ".agents" / "hooks.json"
            hooks.write_text('{"version": 1, "hooks": {}}\n', encoding="utf-8")
            self.assertEqual(sync_agent_rules.main(["--root", str(root), "--check"]), 0)


class TestAntigravityHooksGuard(unittest.TestCase):
    def test_repo_hooks_json_is_valid(self) -> None:
        hooks = json.loads((REPO_ROOT / ".agents" / "hooks.json").read_text(encoding="utf-8"))
        self.assertEqual(hooks["version"], 1)
        self.assertIn("PreToolUse", hooks["hooks"])
        self.assertIn("PostToolUse", hooks["hooks"])
        self.assertIn("Stop", hooks["hooks"])

    def test_blocks_dangerous_commands_and_allows_safe_ones(self) -> None:
        for cmd in (
            "git push --force origin main",
            "git push -f origin feat",
            "git commit --no-verify -m 'skip'",
            "cat .env.production",
            "head ~/.aws/credentials",
            "type secrets/token.pem",
        ):
            with self.subTest(cmd=cmd):
                allowed, reason = guard.check_command(cmd)
                self.assertFalse(allowed)
                self.assertIsNotNone(reason)

        for cmd in (
            "python -m unittest discover -s tests -v",
            "ruff check .",
            "git push -u origin feat/antigravity-hooks",
        ):
            with self.subTest(cmd=cmd):
                allowed, reason = guard.check_command(cmd)
                self.assertTrue(allowed, reason)

    def test_eval_lock_blocks_locked_paths_and_allows_source_edits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".eval-lock.json").write_text(
                json.dumps({"locked_paths": ["tests/", "manifests/wave3.json"]}),
                encoding="utf-8",
            )
            blocked_test = json.dumps({"TargetFile": str(root / "tests" / "test_airlock.py")})
            allowed, reason = guard.check_edit(blocked_test, root)
            self.assertFalse(allowed)
            self.assertIn("eval_lock", reason or "")

            blocked_manifest = json.dumps({"TargetFile": "manifests/wave3.json"})
            allowed_m, _ = guard.check_edit(blocked_manifest, root)
            self.assertFalse(allowed_m)

            allowed_src, reason_src = guard.check_edit(
                json.dumps({"TargetFile": "src/mellyn/core.py"}),
                root,
            )
            self.assertTrue(allowed_src, reason_src)

    def test_corrupted_eval_lock_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".eval-lock.json").write_text("{not-valid-json", encoding="utf-8")
            allowed, _ = guard.check_edit(json.dumps({"TargetFile": "tests/test_x.py"}), root)
            self.assertFalse(allowed)

    def test_cli_returns_exit_code_2_when_blocked(self) -> None:
        proc = subprocess.run(  # noqa: S603 - fixed local script invocation in test
            [
                sys.executable,
                str(SCRIPTS_DIR / "antigravity_hooks_guard.py"),
                "--mode",
                "command",
                "--input",
                "git push --force origin main",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("BLOCKED", proc.stderr)


if __name__ == "__main__":
    unittest.main()
