"""Single source of truth for which ecosystems SupplyGuard can analyse.

An ecosystem is only marked `analysis_supported` once its parser and vulnerability
integration exist and pass their fixture tests. Detection alone does not count.
"""

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Ecosystem:
    id: str
    label: str
    tools: tuple[str, ...]
    analysis_supported: bool = False


ECOSYSTEMS: dict[str, Ecosystem] = {
    e.id: e
    for e in [
        Ecosystem("npm", "npm / pnpm / Yarn", ("npm", "pnpm", "yarn", "bun")),
        Ecosystem(
            "pypi",
            "Python (pip, Poetry, uv, Pipenv)",
            ("pip", "poetry", "uv", "pipenv", "pdm", "pyproject", "setuptools"),
        ),
        Ecosystem("maven", "Java (Maven, Gradle)", ("maven", "gradle")),
        Ecosystem("nuget", ".NET (NuGet)", ("nuget",)),
        Ecosystem("go", "Go modules", ("go",)),
        Ecosystem("cargo", "Rust (Cargo)", ("cargo",)),
        Ecosystem("packagist", "PHP (Composer)", ("composer",)),
        Ecosystem("rubygems", "Ruby (Bundler)", ("bundler",)),
        Ecosystem("container", "Containers (Dockerfile, Compose)", ("docker", "compose")),
    ]
}


def as_dicts() -> list[dict]:
    return [asdict(e) for e in ECOSYSTEMS.values()]
