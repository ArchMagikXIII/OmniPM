import io
import os
import tempfile
import unittest
from argparse import Namespace
from unittest import mock

from omni.cli import _aur_edit_text, _aur_review_files, _aur_review_prompt


def args(**kw):
    base = {"yes": False, "review": False, "edit": False, "json": False}
    base.update(kw)
    return Namespace(**base)


class TestAurReviewPrompt(unittest.TestCase):
    def _choice(self, typed):
        with mock.patch("builtins.input", return_value=typed):
            return _aur_review_prompt()

    def test_enter_continues(self):
        self.assertEqual(self._choice(""), "build")

    def test_c_continues(self):
        self.assertEqual(self._choice("c"), "build")

    def test_y_continues(self):
        self.assertEqual(self._choice("y"), "build")

    def test_v_views(self):
        self.assertEqual(self._choice("v"), "view")

    def test_e_edits(self):
        self.assertEqual(self._choice("e"), "edit")

    def test_a_aborts(self):
        self.assertEqual(self._choice("a"), "abort")

    def test_garbage_aborts(self):
        self.assertEqual(self._choice("xyz"), "abort")

    def test_eof_aborts(self):
        with mock.patch("builtins.input", side_effect=EOFError):
            self.assertEqual(_aur_review_prompt(), "abort")


class TestAurReviewFiles(unittest.TestCase):
    def test_yes_skips_popup(self):
        with mock.patch("omni.cli.sys.stdin.isatty", return_value=False):
            proceed, pb, isx = _aur_review_files(
                args(yes=True), git_url="https://aur.archlinux.org/foo.git",
                pkgbuild="pkgname=foo", install_name=None, install_script=None,
            )
        self.assertTrue(proceed)
        self.assertEqual(pb, "pkgname=foo")

    def test_noninteractive_without_yes_refuses(self):
        with mock.patch("omni.cli.sys.stdin.isatty", return_value=False):
            proceed, _, _ = _aur_review_files(
                args(), git_url="https://aur.archlinux.org/foo.git",
                pkgbuild="pkgname=foo", install_name=None, install_script=None,
            )
        self.assertFalse(proceed)

    def test_enter_builds(self):
        with mock.patch("omni.cli.sys.stdin.isatty", return_value=True), \
             mock.patch("builtins.input", return_value=""):
            proceed, pb, _ = _aur_review_files(
                args(), git_url="https://aur.archlinux.org/foo.git",
                pkgbuild="pkgname=foo", install_name=None, install_script=None,
            )
        self.assertTrue(proceed)

    def test_abort_stops(self):
        with mock.patch("omni.cli.sys.stdin.isatty", return_value=True), \
             mock.patch("builtins.input", return_value="a"):
            proceed, _, _ = _aur_review_files(
                args(), git_url="https://aur.archlinux.org/foo.git",
                pkgbuild="pkgname=foo", install_name=None, install_script=None,
            )
        self.assertFalse(proceed)

    def test_view_then_build(self):
        answers = iter(["v", "c"])
        with mock.patch("omni.cli.sys.stdin.isatty", return_value=True), \
             mock.patch("builtins.input", lambda prompt="": next(answers)):
            proceed, _, _ = _aur_review_files(
                args(), git_url="https://aur.archlinux.org/foo.git",
                pkgbuild="pkgname=foo", install_name="foo.install", install_script="post_install() { :; }",
            )
        self.assertTrue(proceed)

    def test_edit_then_build_uses_edited_text(self):
        with mock.patch("omni.cli.sys.stdin.isatty", return_value=True), \
             mock.patch("builtins.input", side_effect=["e", "c"]), \
             mock.patch("omni.cli._aur_edit_text", return_value="pkgname=foo-edited"):
            proceed, pb, _ = _aur_review_files(
                args(), git_url="https://aur.archlinux.org/foo.git",
                pkgbuild="pkgname=foo", install_name=None, install_script=None,
            )
        self.assertTrue(proceed)
        self.assertEqual(pb, "pkgname=foo-edited")

    def test_review_flag_forces_popup_even_with_yes(self):
        with mock.patch("omni.cli.sys.stdin.isatty", return_value=True), \
             mock.patch("builtins.input", return_value="a"):
            proceed, _, _ = _aur_review_files(
                args(yes=True, review=True), git_url="https://aur.archlinux.org/foo.git",
                pkgbuild="pkgname=foo", install_name=None, install_script=None,
            )
        self.assertFalse(proceed)


class TestAurEditText(unittest.TestCase):
    def test_editor_roundtrip(self):
        # Fake editor: appends a line via shell, EDITOR="python3 -c ..."
        script = "import sys; p = sys.argv[1]; open(p, 'a').write('\\n# edited\\n')"
        env_editor = f"python3 -c \"{script}\""
        with mock.patch.dict(os.environ, {"EDITOR": env_editor}):
            out = _aur_edit_text("PKGBUILD", "pkgname=foo")
        self.assertIn("# edited", out)
        self.assertIn("pkgname=foo", out)

    def test_editor_failure_keeps_original(self):
        with mock.patch.dict(os.environ, {"EDITOR": "false"}):
            out = _aur_edit_text("PKGBUILD", "pkgname=foo")
        self.assertEqual(out, "pkgname=foo")


if __name__ == "__main__":
    unittest.main()
