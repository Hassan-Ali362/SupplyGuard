"""Single source of truth for which ecosystems SupplyGuard can analyse.

An ecosystem is only marked `analysis_supported` once its parser and vulnerability
integration exist and pass their fixture tests. Detection alone does not count.
"""

from dataclasses import asdict, dataclass

# What-if changes need a client for the registry and its rules for version ranges.
# Of Java, only Maven projects, and of .NET none with a packages.config: Gradle lockfiles
# and that format do not say what needs what.
SIMULATED = (
    *("npm", "pypi", "go", "cargo", "maven", "packagist", "rubygems", "nuget"),
    *("pub", "hex", "swift"),
)


@dataclass(frozen=True)
class Ecosystem:
    id: str
    label: str
    tools: tuple[str, ...]
    analysis_supported: bool = False
    # Lockfile formats whose packages are actually checked, when analysis is supported.
    analysed_formats: tuple[str, ...] = ()

    @property
    def simulation_supported(self) -> bool:
        return self.id in SIMULATED


ECOSYSTEMS: dict[str, Ecosystem] = {
    e.id: e
    for e in [
        Ecosystem(
            "npm",
            "npm / pnpm / Yarn / Bun",
            ("npm", "pnpm", "yarn", "bun"),
            analysis_supported=True,
            analysed_formats=(
                "package-lock.json / npm-shrinkwrap.json (v1-v3)",
                "pnpm-lock.yaml (v6, v9)",
                "yarn.lock (Yarn 1 and later)",
                "bun.lock",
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
        Ecosystem(
            "maven",
            "Java (Maven, Gradle)",
            ("maven", "gradle"),
            analysis_supported=True,
            analysed_formats=("pom.xml (resolved from Maven Central)", "gradle.lockfile"),
        ),
        Ecosystem(
            "nuget",
            ".NET (NuGet)",
            ("nuget",),
            analysis_supported=True,
            analysed_formats=(
                "packages.lock.json",
                "packages.config",
                "project files (direct packages only)",
            ),
        ),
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
        Ecosystem(
            "packagist",
            "PHP (Composer)",
            ("composer",),
            analysis_supported=True,
            analysed_formats=("composer.lock",),
        ),
        Ecosystem(
            "rubygems",
            "Ruby (Bundler)",
            ("bundler",),
            analysis_supported=True,
            analysed_formats=("Gemfile.lock",),
        ),
        Ecosystem(
            "pub",
            "Dart and Flutter (pub)",
            ("pub",),
            analysis_supported=True,
            analysed_formats=("pubspec.lock",),
        ),
        Ecosystem(
            "hex",
            "Elixir (Mix)",
            ("mix",),
            analysis_supported=True,
            analysed_formats=("mix.lock",),
        ),
        Ecosystem(
            "swift",
            "Swift (Swift Package Manager)",
            ("swiftpm",),
            analysis_supported=True,
            analysed_formats=("Package.resolved",),
        ),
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
    return [
        asdict(e) | {"simulation_supported": e.simulation_supported} for e in ECOSYSTEMS.values()
    ]
