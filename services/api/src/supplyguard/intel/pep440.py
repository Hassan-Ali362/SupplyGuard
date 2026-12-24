"""Python version ordering (PEP 440) for OSV range evaluation."""

from packaging.version import InvalidVersion, Version

# OSV "introduced: 0": below every real version, including pre-releases of 0.
ZERO = Version("0.dev0")


def parse(text: str) -> Version | None:
    try:
        return Version(text.strip())
    except InvalidVersion:
        return None
