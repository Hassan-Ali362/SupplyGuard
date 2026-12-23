from pathlib import Path

from supplyguard.ingestion.manifests import classify, detect


def _tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)


def test_classify() -> None:
    assert classify("package.json") == ("npm", "manifest", "npm")
    assert classify("pnpm-lock.yaml") == ("npm", "lockfile", "pnpm")
    assert classify("requirements-dev.txt") == ("pypi", "manifest", "pip")
    assert classify("App.csproj") == ("nuget", "manifest", "nuget")
    assert classify("Dockerfile.prod") == ("container", "container", "docker")
    assert classify("README.md") is None
    assert classify("PACKAGE.JSON") is None  # package managers are case-sensitive


def test_detect_skips_vendored_and_flags_missing_lockfiles(tmp_path: Path) -> None:
    _tree(
        tmp_path,
        {
            "package.json": "{}",
            "package-lock.json": "{}",
            "packages/ui/package.json": "{}",  # workspace member: root lockfile covers it
            "node_modules/left-pad/package.json": "{}",
            "vendor/x/composer.json": "{}",
            "svc/requirements.txt": "flask\n",
            "svc/app.py": "x = 1\n" * 50,
            "web/index.ts": "export {}\n",
            "go.mod": "module x\n",
            "go.sum": "",
        },
    )
    result = detect(tmp_path)
    paths = {m.path for m in result.manifests}
    assert paths == {
        "package.json",
        "package-lock.json",
        "packages/ui/package.json",
        "svc/requirements.txt",
        "go.mod",
        "go.sum",
    }
    assert result.summary["manifests_without_lockfile"] == ["svc/requirements.txt"]
    assert set(result.summary["skipped_directories"]) == {"node_modules", "vendor"}
    langs = {lang["name"] for lang in result.summary["languages"]}
    assert langs == {"Python", "TypeScript"}
    eco = {e["ecosystem"]: e for e in result.summary["ecosystems"]}
    assert eco["npm"]["manifests"] == 2 and eco["npm"]["lockfiles"] == 1
