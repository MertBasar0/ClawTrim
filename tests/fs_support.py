"""Filesystem fixtures shared by the offline checks."""
import unittest


def make_symlink(link, target, *, directory=False):
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 1314:
            raise unittest.SkipTest("Windows requires permission to create the symlink fixture") from exc
        raise
