"""Packages the repository's rules/ into the wheel as soc_core/rules.

Everything else is in pyproject.toml. rules/ stays at the repository root,
where the Sigma tooling, the compile targets and CI expect it; this copies it
in at build time, so an installed soc_core (a wheel, the container image) has
its detection rules instead of silently classifying everything as benign.
"""
import shutil
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py


class build_py_with_rules(build_py):
    def run(self):
        super().run()
        src = Path(__file__).resolve().parent / "rules"
        if not src.is_dir():
            raise SystemExit(f"rules/ not found next to setup.py ({src}); "
                             f"refusing to build a soc_core without its rules")
        dst = Path(self.build_lib) / "soc_core" / "rules"
        shutil.copytree(src, dst, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("*.pyc", "__pycache__"))


setup(cmdclass={"build_py": build_py_with_rules})
