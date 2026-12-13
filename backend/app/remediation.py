"""Remediation planning.

A finding without a next step is trivia. This module turns one finding into an ordered,
copy-pasteable plan, chosen from facts we already hold: the ecosystem, the installed
version, the first fixed release, whether the package is direct or transitive, and the
path it arrived through.

Everything here is deterministic text over published facts — no model, no guessing. When
a recommended upgrade could still be risky (range-only match, no published fix) the plan
says so instead of sounding confident.
"""

from __future__ import annotations

from dataclasses import dataclass, field

NPM = "npm"
PYPI = "PyPI"


@dataclass
class Plan:
    summary: str
    effort: str  # low | medium | high
    steps: list[dict] = field(default_factory=list)
    caveat: str | None = None

    def as_dict(self) -> dict:
        return {
            "summary": self.summary,
            "effort": self.effort,
            "steps": self.steps,
            "caveat": self.caveat,
        }


def _step(title: str, detail: str, command: str | None = None) -> dict:
    return {"title": title, "detail": detail, "command": command}


def _install(name: str, version: str, ecosystem: str) -> str:
    if ecosystem == NPM:
        return f"npm install {name}@{version} --save-exact"
    return f"pip install \"{name}=={version}\""


def _uninstall(name: str, ecosystem: str) -> str:
    return f"npm uninstall {name}" if ecosystem == NPM else f"pip uninstall -y {name}"


def _parent_name(path_names: list[str], package: str) -> str | None:
    """The top-level package that pulls a transitive dependency in.

    A dependency path looks like ``[project_name, top_level_package, …, package]``, so the
    project name itself must be skipped: it is not something you can install.
    """
    names = [name for name in path_names if name and name not in {"root", "(project)"}]
    if len(names) > 1 and names[1] != package:
        return names[1]
    for name in reversed(names):
        if name != package:
            return name
    return None


def plan(
    *,
    package: str,
    installed: str | None,
    ecosystem: str | None,
    fixed_version: str | None,
    is_direct: bool,
    dependents: int,
    path_names: list[str] | None = None,
    confidence: float = 1.0,
    malicious: bool = False,
    advisory_id: str = "",
    scope: str = "direct",
) -> Plan:
    eco = ecosystem or NPM
    path = list(path_names or [])
    tool = "npm" if eco == NPM else "pip"

    # 1. Malicious release: patching is not the answer, removal is.
    if malicious:
        parent = _parent_name(path, package)
        steps = [
            _step(
                "Remove the package",
                f"`{package}` is registered as malicious. Uninstall it (or the package that "
                f"pulls it in) and reinstall from a clean tree.",
                _uninstall(package, eco),
            )
        ]
        if parent and parent != package:
            steps.append(
                _step(
                    "Or remove the dependency that needs it",
                    f"If `{package}` is not used directly, it arrives through `{parent}`. "
                    f"Upgrade or replace `{parent}` so the malicious version disappears.",
                    _install(parent, "latest", eco),
                )
            )
        steps.append(
            _step(
                "Reinstall from scratch",
                "Delete `node_modules` (or the virtualenv) and reinstall so no cached copy "
                "of the bad release survives.",
                "rm -rf node_modules package-lock.json && npm install"
                if eco == NPM
                else "pip install --force-reinstall -r requirements.txt",
            )
        )
        return Plan(
            summary=f"Replace the malicious release of {package}.",
            effort="medium",
            steps=steps,
            caveat=f"OSV {advisory_id} publishes no CVSS score; treat it as urgent anyway.",
        )

    # 2. Direct dependency with a published fix.
    if fixed_version and is_direct:
        steps = [
            _step(
                "Upgrade to the first fixed release",
                f"Move `{package}` from {installed or 'the installed version'} to "
                f"{fixed_version} (the first version without {advisory_id}).",
                _install(package, fixed_version, eco),
            ),
            _step(
                "Regenerate the lockfile",
                "Commit the regenerated lockfile so every environment resolves the fixed version.",
                "npm install" if eco == NPM else "pip freeze > requirements.txt",
            ),
            _step(
                "Re-scan to confirm",
                "Run the same manifest again; this advisory should disappear while the number "
                "of other findings stays the same.",
                None,
            ),
        ]
        caveat = None
        if confidence < 0.9:
            caveat = (
                "The installed version was inferred from a range, not a lockfile. Confirm the "
                "resolved version first; the upgrade may already be in place."
            )
        return Plan(
            summary=f"Upgrade {package} to {fixed_version}.",
            effort="low",
            steps=steps,
            caveat=caveat,
        )

    # 3. Transitive dependency with a published fix.
    if fixed_version and not is_direct:
        parent = _parent_name(path, package) or "the package that pulls it in"
        steps = [
            _step(
                "Prefer upgrading the parent",
                f"`{package}` is installed indirectly through `{parent}`. Upgrading the parent "
                "is the cleanest fix because it keeps the parent's own compatibility range.",
                _install(parent, "latest", eco) if parent != "the package that pulls it in" else None,
            ),
        ]
        if eco == NPM:
            steps.append(
                _step(
                    "Otherwise pin the nested version",
                    f"If `{parent}` cannot move yet, force the fixed version with an npm "
                    f"override and reinstall.",
                    f'npm pkg set overrides.{package}="{fixed_version}" && npm install',
                )
            )
        else:
            steps.append(
                _step(
                    "Otherwise constrain the nested version",
                    f"If `{parent}` cannot move yet, add a constraint so pip resolves "
                    f"{fixed_version} or newer.",
                    f'echo "{package}>={fixed_version}" >> constraints.txt\n'
                    "pip install -r requirements.txt -c constraints.txt",
                )
            )
        steps.append(
            _step(
                "Re-scan to confirm",
                "Re-run the scan: the finding should clear and the parent should stay healthy.",
                None,
            )
        )
        return Plan(
            summary=f"Upgrade {parent} (which brings {package}) or pin {package} to {fixed_version}.",
            effort="medium",
            steps=steps,
        )

    # 4. No published fix: contain, isolate, watch.
    steps = [
        _step(
            "Check whether you are exposed",
            f"No fixed release is published for {advisory_id}. Open the advisory and read the "
            "affected function; if your code never reaches it, the practical risk is lower.",
        )
    ]
    if scope == "dev":
        steps.append(
            _step(
                "Keep it out of production",
                "This is a development dependency. Confirm it is not shipped in the built "
                "artifact or called by runtime code.",
                None,
            )
        )
    else:
        steps.append(
            _step(
                "Contain the version",
                "Pin the current version so a silent resolution change cannot make it worse, "
                "and plan a replacement or a temporary guard in your code.",
                f'npm pkg set overrides.{package}="{installed or "current"}" && npm install'
                if eco == NPM
                else f'echo "{package}=={installed}" > constraints.txt' if installed else None,
            )
        )
        steps.append(
            _step(
                "Reduce the blast radius",
                f"{dependents} package{'s' if dependents != 1 else ''} depend on it, so treat any "
                "upgrade as a wider change and run the test suite afterwards.",
                None,
            )
        )
    steps.append(
        _step(
            "Watch the advisory",
            "Re-scan on a schedule; when a fixed release ships, the plan becomes a one-line "
            "upgrade.",
            None,
        )
    )
    return Plan(
        summary=f"No patch yet — contain {package} and track {advisory_id}.",
        effort="high",
        steps=steps,
        caveat="A version exists check cannot tell whether your code calls the vulnerable function.",
    )


# Convenience used by the dashboard: group plans by the command they would run.
def effort_rank(effort: str) -> int:
    return {"low": 0, "medium": 1, "high": 2}.get(effort, 3)


def by_id(*, package: str, installed: str | None, ecosystem: str | None) -> str:
    """Stable key so the UI can group identical plans."""
    return f"{(ecosystem or 'npm').lower()}|{package}@{installed or 'range'}"


__all__ = ["Plan", "plan", "effort_rank", "by_id", "NPM", "PYPI", "shorten"]


def shorten(name: str) -> str:  # pragma: no cover - tiny helper kept for callers
    return name.rsplit("/", 1)[-1]
