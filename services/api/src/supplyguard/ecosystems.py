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
    # Lockfile formats whose packages are actually checked, when analysis is supported.
    analysed_formats: tuple[str, ...] = ()


ECOSYSTEMS: dict[str, Ecosystem] = {
    e.id: e
    for e in [
        Ecosystem(
            "npm",
            "npm / pnpm / Yarn",
            ("npm", "pnpm", "yarn", "bun"),
            analysis_supported=True,
            analysed_formats=(
                "package-lock.json / npm-shrinkwrap.json (v1-v3)",
                "pnpm-lock.yaml (v6, v9)",
                "yarn.lock (Yarn Classic v1)",
            ),
        ),
        Ecosystem(
            "pypi",
            "Python (pip, Poetry, uv, PDM, Pipenv)",
            ("pip", "poetry", "uv", "pipenv", "pdm", "pyproject", "setuptools"),
            analysis_supported=True,
            analysed_formats=(
                "poetry.lock",
                "uv.lock (version 1)",
                "pdm.lock",
                "Pipfile.lock",
                "requirements files (packages with an exact version)",
            ),
        ),
        Ecosystem("maven", "Java (Maven, Gradle)", ("maven", "gradle")),
        Ecosystem("nuget", ".NET (NuGet)", ("nuget",)),
        Ecosystem(
            "go",
            "Go modules",
            ("go",),
            analysis_supported=True,
            analysed_formats=("go.mod (complete from Go 1.17)",),
        ),
        Ecosystem(
            "cargo",
            "Rust (Cargo)",
            ("cargo",),
            analysis_supported=True,
            analysed_formats=("Cargo.lock",),
        ),
        Ecosystem("packagist", "PHP (Composer)", ("composer",)),
        Ecosystem("rubygems", "Ruby (Bundler)", ("bundler",)),
        Ecosystem(
            "container",
            "Containers (Dockerfile, Compose)",
            ("docker", "compose"),
            analysis_supported=True,
            analysed_formats=("Dockerfile, Compose file (settings and base image versions)",),
        ),
    ]
}


def as_dicts() -> list[dict]:
    return [asdict(e) for e in ECOSYSTEMS.values()]
