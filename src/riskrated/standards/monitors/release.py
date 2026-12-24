"""Rules about what a release pipeline produces: integrity information and provenance.

Languages: CI YAML. A *release workflow* is a CI file that is triggered by a published release or a
pushed tag (GitHub Actions `on: release` or `on: push: tags`), or that visibly publishes
(`twine upload`, `npm publish`, `gh release create`, `docker push`, a release action, ...). Each
such file must show the marker the rule asks for. Text only: nothing is run, and a release made by
hand or by a script the workflow calls is not seen.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from ..monitorkit import Finding, Rule, Scan, SourceFile, ci_commands, tool_pattern
from ..monitorkit.model import KIND_CONFIG
from .ci import UNREADABLE_CI as UNREADABLE_CI

_PUBLISH_CMD = tool_pattern(
    "twine upload",
    "npm publish",
    "yarn publish",
    "pnpm publish",
    "yarn npm publish",
    "cargo publish",
    "gh release create",
    "gh release upload",
    "docker push",
    "goreleaser",
    "mvn deploy",
    "gradle publish",
    "gradlew publish",
    "uv publish",
    "poetry publish",
    "flit publish",
    "gem push",
    "dotnet nuget push",
    "helm push",
    "semantic-release",
    "vsce publish",
    "hatch publish",
    "maturin publish",
)
_PUBLISH_USES = (
    "softprops/action-gh-release",
    "pypa/gh-action-pypi-publish",
    "goreleaser/goreleaser-action",
    "ncipollo/release-action",
    "actions/create-release",
    "js-devtools/npm-publish",
    "slsa-framework/slsa-github-generator",
    "actions/upload-release-asset",
    "googleapis/release-please-action",
    "google-github-actions/release-please-action",
)

_SUM_CMD = re.compile(
    r"(?<![\w.-])(sha(1|224|256|384|512)sum|shasum|b2sum|md5sum|get-filehash|"
    r"openssl\s+(dgst|sha\d+|md5))(?![\w-])",
    re.IGNORECASE,
)
_CHECKING = re.compile(r"\s(-c|--check)\b")
_GPG_SIGN = re.compile(
    r"(?<![\w.-])gpg2?\b.*(--detach-sig(n)?|--clearsign|--sign\b|\s-[a-z]*[bs][a-z]*\s)",
    re.IGNORECASE,
)
_SIGN_CMD = tool_pattern(
    "cosign sign",
    "cosign sign-blob",
    "cosign attest",
    "cosign attest-blob",
    "minisign",
    "signify",
    "sigstore sign",
    "python -m sigstore sign",
    "notation sign",
    "rekor-cli upload",
)
_PROVENANCE_FLAG = re.compile(r"--provenance(?![\w-])(?!\s*=?\s*false)")
_SBOM_FLAG = re.compile(r"--sbom(?![\w-])(?!\s*=?\s*false)")
_SBOM_CMD = tool_pattern(
    "syft",
    "cdxgen",
    "cyclonedx-py",
    "cyclonedx-bom",
    "cyclonedx-npm",
    "cyclonedx-gomod",
    "cyclonedx-cli",
    "cyclonedx",
    "sbom-tool",
    "cargo cyclonedx",
    "cargo sbom",
    "cargo-sbom",
    "spdx-sbom-generator",
    "docker sbom",
    "docker scout sbom",
    "jake sbom",
)
_SBOM_FORMAT = re.compile(r"--(format|output|sbom-format)[= ]+['\"]?(cyclonedx|spdx)", re.I)

_SIGN_USES = (
    "slsa-framework/slsa-github-generator",
    "actions/attest",
    "actions/attest-build-provenance",
    "sigstore/gh-action-sigstore-python",
    "crazy-max/ghaction-import-gpg",
    "actions/attest-sbom",
)
_PROVENANCE_USES = (
    "slsa-framework/slsa-github-generator",
    "actions/attest",
    "actions/attest-build-provenance",
    "actions/attest-sbom",
    "anchore/sbom-action",
    "cyclonedx/gh-",
    "advanced-security/sbom-",
    "kubernetes-sigs/release-actions/generate-sbom",
    "aquasecurity/trivy-action/sbom",
)


def _events(data: Any) -> tuple[set[str], bool]:
    """GitHub `on:` events and whether `push` is limited to tags."""
    if not isinstance(data, dict):
        return set(), False
    on = data.get("on", data.get(True))
    if isinstance(on, str):
        return {on}, False
    if isinstance(on, list):
        return {str(x) for x in on}, False
    if isinstance(on, dict):
        push = on.get("push")
        tags = isinstance(push, dict) and "tags" in push
        return {str(k) for k in on}, tags
    return set(), False


def _truthy(value: Any) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() in ("true", "1"))


def release_reason(f: SourceFile) -> str | None:
    """Why this CI file counts as a release workflow, or None."""
    assert f.config is not None
    events, tags = _events(f.config.data)
    if "release" in events:
        return "triggered by a release"
    if "push" in events and tags:
        return "triggered by a tag push"
    for cmd in ci_commands(f):
        if cmd.is_uses:
            if cmd.text.strip().lower().split("@", 1)[0].startswith(_PUBLISH_USES):
                return "runs a release action"
            continue
        if any(_PUBLISH_CMD.search(s) for s in cmd.statements()):
            return "runs a publish command"
    return None


def _flag_on(f: SourceFile, key: str) -> bool:
    """A `with: {sbom: true}` or `with: {provenance: true | mode=max}` on any step."""
    assert f.config is not None
    for e in f.config.entries:
        if e.key != key or len(e.path) < 2 or e.path[-2] != "with":
            continue
        if _truthy(e.value):
            return True
        if key == "provenance" and isinstance(e.value, str) and e.value.lower().startswith("mode="):
            return True
    return False


def has_integrity(f: SourceFile) -> bool:
    for cmd in ci_commands(f):
        if cmd.is_uses:
            if cmd.text.strip().lower().split("@", 1)[0].startswith(_SIGN_USES):
                return True
            continue
        for stmt in cmd.statements():
            if _SUM_CMD.search(stmt) and not _CHECKING.search(stmt):
                return True
            if _GPG_SIGN.search(stmt) or _SIGN_CMD.search(stmt):
                return True
            if _PROVENANCE_FLAG.search(stmt) and "publish" in stmt:
                return True
    return _flag_on(f, "provenance")


def has_provenance(f: SourceFile) -> bool:
    for cmd in ci_commands(f):
        if cmd.is_uses:
            if cmd.text.strip().lower().split("@", 1)[0].startswith(_PROVENANCE_USES):
                return True
            continue
        for stmt in cmd.statements():
            if _SBOM_CMD.search(stmt) or _PROVENANCE_FLAG.search(stmt) or _SBOM_FLAG.search(stmt):
                return True
            if _SBOM_FORMAT.search(stmt) and re.search(
                r"\b(sbom|bom)\b|syft|trivy|cdx", stmt, re.I
            ):
                return True
    return _flag_on(f, "sbom") or _flag_on(f, "provenance")


def _check(scan: Scan, marker: str, has: Any) -> Iterable[Finding]:
    releases = [(f, r) for f in scan.files if (r := release_reason(f)) is not None]
    if not releases:
        yield Finding(
            "",
            0,
            "no CI workflow that builds a release was found "
            "(triggered by a release or tag, or publishing a package)",
        )
        return
    for f, why in releases:
        if not has(f):
            yield Finding(f.path, 1, f"release workflow ({why}) does not {marker}")


def _integrity(scan: Scan) -> Iterable[Finding]:
    return _check(scan, "generate checksums or signatures for what it publishes", has_integrity)


def _provenance(scan: Scan) -> Iterable[Finding]:
    return _check(scan, "generate an SBOM or build provenance", has_provenance)


_BLIND = (
    "Reads CI YAML only. A release made by hand or by a script, Makefile or workflow the file "
    "calls is not seen, nor is whether the published file is the one that was {what}, whether "
    "the output is attached to the release, or whether anyone verifies it."
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="release.integrity-info",
        title="Each release workflow generates checksums or signatures",
        kind=KIND_CONFIG,
        languages=("ci-yaml",),
        presence=True,
        unreadable=UNREADABLE_CI,
        detect=_integrity,
        blind_spots=_BLIND.format(what="summed or signed"),
        remedy="Add a step to each release workflow that writes checksums or signs the artefacts.",
    ),
    Rule(
        id="release.provenance-generated",
        title="Each release workflow generates an SBOM or build provenance",
        kind=KIND_CONFIG,
        languages=("ci-yaml",),
        presence=True,
        unreadable=UNREADABLE_CI,
        detect=_provenance,
        blind_spots=_BLIND.format(what="described"),
        remedy="Add a step to each release workflow that generates an SBOM or build provenance.",
    ),
)
