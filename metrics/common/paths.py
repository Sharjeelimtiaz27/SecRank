"""Repository paths and config loading used by all experiment scripts."""
import json
import os

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def rpath(*parts):
    """Absolute path of a repo-relative path given with forward slashes."""
    return os.path.join(REPO_ROOT, *parts)


def posix(p):
    return p.replace(os.sep, "/")


def read_text(rel_or_abs):
    """Read a text file with universal newlines (CRLF checkouts become '\\n')."""
    p = rel_or_abs if os.path.isabs(rel_or_abs) else rpath(rel_or_abs)
    with open(p, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def load_modules():
    """Return the 'modules' dict of config/modules.json (logical module key -> entry)."""
    with open(rpath("config", "modules.json"), encoding="utf-8") as fh:
        return json.load(fh)["modules"]


def module_keys():
    return sorted(load_modules().keys())


def ensure_dir(rel_or_abs):
    p = rel_or_abs if os.path.isabs(rel_or_abs) else rpath(rel_or_abs)
    os.makedirs(p, exist_ok=True)
    return p


def write_text(rel_or_abs, text):
    """Write with LF line endings; the files are used by JasperGold on Linux."""
    p = rel_or_abs if os.path.isabs(rel_or_abs) else rpath(rel_or_abs)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return p
