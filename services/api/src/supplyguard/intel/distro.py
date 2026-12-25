"""Version order of Debian/Ubuntu and Alpine packages, and end-of-life dates.

Versions that do not follow the format give None, never a guess."""

import json
import re
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Any

# -- Debian (deb-version(7)) -------------------------------------------------------------

_DEB = re.compile(r"(?:(\d+):)?([0-9A-Za-z.+~:-]+?)(?:-([0-9A-Za-z.+~]+))?$")


def _order(char: str) -> int:
    if char == "~":  # sorts before everything, even the end
        return -1
    return ord(char) if char.isalpha() else ord(char) + 256


def _deb_part(text: str) -> tuple:
    key: list[Any] = []
    pos = 0
    while pos < len(text) or not key:
        start = pos
        while pos < len(text) and not text[pos].isdigit():
            pos += 1
        key.append((*(_order(c) for c in text[start:pos]), 0))
        start = pos
        while pos < len(text) and text[pos].isdigit():
            pos += 1
        key.append(int(text[start:pos] or 0))
    return (*key, (0,))


def parse_deb(text: str) -> tuple | None:
    if len(text) > 256 or not (m := _DEB.fullmatch(text.strip())):
        return None
    return (int(m.group(1) or 0), _deb_part(m.group(2)), _deb_part(m.group(3) or ""))


DEB_ZERO = (-1, (), ())

# -- Alpine (apk) ------------------------------------------------------------------------

_APK = re.compile(
    r"(\d+(?:\.\d+)*)([a-z]?)((?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*)"
    r"(?:~[0-9a-f]+)?(?:-r(\d+))?$"
)
_SUFFIX = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4}
_SUFFIX["p"] = 5


def parse_apk(text: str) -> tuple | None:
    if len(text) > 256 or not (m := _APK.fullmatch(text.strip())):
        return None
    suffixes = [
        (_SUFFIX[name], int(number or 0))
        for name, number in re.findall(r"_([a-z]+)(\d*)", m.group(3))
    ]
    numbers = tuple(int(n) for n in m.group(1).split("."))
    return (numbers, m.group(2), (*suffixes, (0, 0)), int(m.group(4) or 0))


APK_ZERO = ((), "", (), 0)

# -- End of life ---------------------------------------------------------------------------

_CODENAMES = {
    "debian": {"jessie": "8", "stretch": "9", "buster": "10", "bullseye": "11", "bookworm": "12",
               "trixie": "13"},
    "ubuntu": {"xenial": "16.04", "bionic": "18.04", "focal": "20.04", "jammy": "22.04",
               "noble": "24.04"},
}  # fmt: skip


@lru_cache
def _dates() -> dict[str, dict[str, str]]:
    path = Path(__file__).with_name("eol.json")
    return json.loads(path.read_text("utf-8"))["products"]


def end_of_life(product: str, version: str, today: date | None = None) -> tuple[str, date] | None:
    """(release, end date) if support for this version has ended; None if it has not, or if
    the product, the version or its end date is not known. `version` may be an image tag."""
    releases = _dates().get(product, {})
    head = version.lower().split("-")[0]
    head = _CODENAMES.get(product, {}).get(head, head)
    parts = head.split(".")
    for length in range(len(parts), 0, -1):
        release = ".".join(parts[:length])
        if release in releases:
            ended = date.fromisoformat(releases[release])
            return (release, ended) if ended <= (today or date.today()) else None
    return None
