"""Which PHP, Ruby or Dart versions a project allows, from its own files.

Their package managers refuse packages that need another version, so a simulated change has to
respect that as well. An empty list means that the file does not say."""

import json
import re

from supplyguard.simulation import ranges
from supplyguard.simulation.declared import dart_sdk

# The last patch release stands for each: every one of a series runs the same packages.
_PHP = [*(f"7.{n}.99" for n in range(5)), *(f"8.{n}.99" for n in range(6))]
_RUBY = [*(f"2.{n}.99" for n in range(3, 8)), *(f"3.{n}.99" for n in range(5)), "4.0.99"]
_DART = [*(f"2.{n}.99" for n in range(12, 20)), *(f"3.{n}.99" for n in range(13))]
_RUBY_LINE = re.compile(r"""^\s*ruby[\s(]+((?:['"][^'"]+['"]\s*,?\s*)+)""", re.MULTILINE)


def allowed_runtimes(text: str) -> list[str]:
    if text.lstrip("\ufeff \r\n\t").startswith("{"):
        return _php(text)
    m = _RUBY_LINE.search(text)
    if m is None:
        return []
    spec = ", ".join(re.findall(r"""['"]([^'"]+)['"]""", m.group(1)))
    return _allowed("rubygems", spec, _RUBY)


def allowed_dart(pubspec: str) -> list[str]:
    spec = dart_sdk(pubspec)
    if spec is None:
        return []
    if "<3.0.0" in spec and not ranges.satisfies("pub", "2.11.99", spec):
        spec = spec.replace("<3.0.0", "<4.0.0")  # Dart 3 reads it like that
    return [v for v in _DART if ranges.satisfies("pub", v, spec)]


def _php(text: str) -> list[str]:
    try:
        manifest = json.loads(text)
        platform = ((manifest.get("config") or {}).get("platform") or {}).get("php")
        required = (manifest.get("require") or {}).get("php")
    except (ValueError, AttributeError, RecursionError):
        return []
    spec = platform or required
    return _allowed("packagist", spec, _PHP) if isinstance(spec, str) else []


def _allowed(ecosystem: str, spec: str, known: list[str]) -> list[str]:
    if re.fullmatch(r"\d+\.\d+(\.\d+)?", spec):  # one exact version
        return [spec]
    return [v for v in known if ranges.satisfies(ecosystem, v, spec)]
