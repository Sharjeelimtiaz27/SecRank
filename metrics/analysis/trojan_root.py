"""Trojan root directory and the file layout of the TES scripts.

The Trojan set lives in one folder:

  rtl/ibex/trojaned_security_modules   the 39 Trojans for the 9 Ibex security-critical
                                       modules. Same file names, category, trigger type
                                       and threshold as RV-TroGen.

config/modules.json lists the Trojans by their paths under this folder. The root maps
each id to <root>/<rtl_module>/<rtl_module>_trojan_<Category>.sv, so the Trojan ids
(and config/trojan_split.json, which is frozen) are stable.

A different root can still be chosen for a one-off comparison:
  --trojan-root <dir>     command-line flag
  AQS_TROJAN_ROOT=<dir>   environment variable
  default                 rtl/ibex/trojaned_security_modules

The default root uses the plain output paths (tag ''); any other root gets a tag so its
results do not mix with the default:

  generated Tcl      jasper/tes/generated<tag>/
  runner             jasper/tes/run_tes<tag>.sh
  variant copies     build/tes_variants<tag>/
  raw JasperGold     results/raw/tes<tag>/            (run_jg.sh stage 'tes<tag>/<mode>')
  parsed TES         results/tes<tag>/<mode>/
  analysis           results/analysis<tag>/<mode>/
  Trojan audit       results/tes/trojan_audit_<root name>.csv

Trigger cut of the trigger_free mode: stopat on the 1-bit activation signal
trojan_active that the repair contract requires.
"""
import os
from dataclasses import dataclass

from metrics.common import paths

ROOT = "rtl/ibex/trojaned_security_modules"
# Kept as aliases so older call sites that pass 'original'/'repaired' still resolve.
ORIGINAL = ROOT
REPAIRED = ROOT
ALIASES = {"original": ROOT, "repaired": ROOT}
ENV_VAR = "AQS_TROJAN_ROOT"
TRIGGER_CUTS = ("counters", "trojan_active")


def normalize(root):
    """Repo-relative POSIX path of a root (accepts aliases, absolute paths inside the repo)."""
    if root is None or root == "":
        return ROOT
    root = ALIASES.get(root, root)
    if os.path.isabs(root):
        rel = os.path.relpath(root, paths.REPO_ROOT)
        if rel.startswith(".."):
            raise ValueError(f"Trojan root {root} is outside the repository {paths.REPO_ROOT}")
        root = rel
    root = paths.posix(root).strip("/")
    while root.startswith("./"):
        root = root[2:]
    return root


def root_name(root):
    return normalize(root).rsplit("/", 1)[-1]


def tag(root):
    """'' for the original root, else '_<suffix>' ('_repaired' for trojaned_security_modules)."""
    root = normalize(root)
    if root == ORIGINAL:
        return ""
    name = root_name(root)
    if name.startswith("trojaned_rtl_"):
        name = name[len("trojaned_rtl_"):]
    return "_" + (name or "root")


def map_file(rel, root):
    """Original Trojan path (as in config/modules.json) -> the same file under root."""
    rel = paths.posix(rel)
    root = normalize(root)
    if not rel.startswith(ORIGINAL + "/"):
        raise ValueError(f"{rel}: not under {ORIGINAL}/ (config/modules.json lists original paths)")
    return root + rel[len(ORIGINAL):]


def exists(rel):
    return os.path.exists(paths.rpath(*rel.split("/")))


def default_trigger_cut(root):
    return "trojan_active"  # the security-module Trojans all expose the 1-bit trojan_active signal


@dataclass(frozen=True)
class Layout:
    root: str
    name: str
    tag: str
    trigger_cut: str
    gen_dir: str
    var_dir: str
    raw: str
    runner: str
    results: str
    analysis: str
    stage: str

    @property
    def compile_tcl(self):
        return f"{self.gen_dir}/compile_check.tcl"

    @property
    def plan_csv(self):
        return f"{self.gen_dir}/plan.csv"

    @property
    def audit_csv(self):
        return audit_csv(self.root)

    @property
    def is_original(self):
        return self.root == ORIGINAL


def audit_csv(root):
    return f"results/tes/trojan_audit_{root_name(root)}.csv"


def layout(root=None, trigger_cut=None):
    root = normalize(root)
    t = tag(root)
    cut = trigger_cut or default_trigger_cut(root)
    if cut not in TRIGGER_CUTS:
        raise ValueError(f"trigger cut {cut!r} must be one of {TRIGGER_CUTS}")
    return Layout(root=root, name=root_name(root), tag=t, trigger_cut=cut,
                  gen_dir=f"jasper/tes/generated{t}", var_dir=f"build/tes_variants{t}",
                  raw=f"results/raw/tes{t}", runner=f"jasper/tes/run_tes{t}.sh",
                  results=f"results/tes{t}", analysis=f"results/analysis{t}", stage=f"tes{t}")


DEFAULT = layout(ORIGINAL)


def _opt(argv, flag):
    if flag in argv:
        i = argv.index(flag)
        if i + 1 >= len(argv):
            raise ValueError(f"{flag} needs a value")
        return argv[i + 1]
    return None


def root_from_argv(argv, env=None):
    """Root selected by --trojan-root / --repaired / AQS_TROJAN_ROOT (default: original)."""
    env = os.environ if env is None else env
    r = _opt(argv, "--trojan-root")
    if r is None and "--repaired" in argv:
        r = REPAIRED
    if r is None:
        r = env.get(ENV_VAR) or None
    return normalize(r)


def layout_from_argv(argv, env=None):
    return layout(root_from_argv(argv, env), _opt(argv, "--trigger-cut"))
