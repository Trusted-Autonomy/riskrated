"""Cases for `release.integrity-info` and `release.provenance-generated`."""

from __future__ import annotations

from . import Case

REL = ".github/workflows/release.yml"


def tag_wf(*steps: str) -> str:
    body = "".join(f"      - {s}\n" for s in steps)
    return (
        "name: release\non:\n  push:\n    tags: ['v*']\njobs:\n  publish:\n"
        "    runs-on: ubuntu-latest\n"
        f"    steps:\n      - uses: actions/checkout@v4\n{body}"
    )


def release_event_wf(*steps: str) -> str:
    body = "".join(f"      - {s}\n" for s in steps)
    return (
        "name: release\non:\n  release:\n    types: [published]\njobs:\n  publish:\n"
        f"    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n{body}"
    )


CI_ONLY = {
    ".github/workflows/ci.yml": (
        "name: ci\non: [push]\njobs:\n  t:\n    steps:\n      - run: pytest\n"
    )
}
JENKINS = {
    "Jenkinsfile": "pipeline { stages { stage('r') { steps { sh 'sha256sum dist/*' } } } }\n"
}

INTEGRITY = Case(
    violating=(
        (
            {REL: tag_wf("run: python -m build", "run: twine upload dist/*")},
            "does not generate checksums",
        ),
        (
            {REL: release_event_wf("run: gh release create $TAG dist/*")},
            "triggered by a release",
        ),
        (CI_ONLY, "no CI workflow that builds a release"),
        (
            {REL: tag_wf("run: sha256sum -c SHA256SUMS", "run: npm publish")},
            "does not generate checksums",
        ),
    ),
    clean=(
        {REL: tag_wf("run: python -m build", "run: sha256sum dist/* > SHA256SUMS")},
        {REL: release_event_wf("run: cosign sign-blob --yes dist/app.tar.gz")},
        {REL: tag_wf("uses: actions/attest-build-provenance@v1", "run: twine upload dist/*")},
        {REL: tag_wf("run: gpg --batch --detach-sign dist/app.tar.gz", "run: npm publish")},
    ),
    unsupported=JENKINS,
    masked=(
        (
            {
                REL: tag_wf("run: twine upload dist/*", "name: sha256sum dist/*")
                + "      # - run: sha256sum dist/* > SHA256SUMS\n"
            },
            "finding",
        ),
    ),
)

PROVENANCE = Case(
    violating=(
        (
            {REL: tag_wf("run: python -m build", "run: twine upload dist/*")},
            "SBOM or build provenance",
        ),
        (
            {REL: release_event_wf("run: docker buildx build --sbom=false --push .")},
            "does not generate",
        ),
        (CI_ONLY, "no CI workflow that builds a release"),
        (
            {REL: tag_wf("run: sha256sum dist/* > SHA256SUMS", "run: npm publish")},
            "does not generate",
        ),
    ),
    clean=(
        {REL: tag_wf("run: syft dir:. -o cyclonedx-json > sbom.json", "run: twine upload dist/*")},
        {REL: release_event_wf("uses: anchore/sbom-action@v0")},
        {REL: tag_wf("run: docker buildx build --provenance=true --sbom=true --push .")},
        {REL: tag_wf("uses: actions/attest-build-provenance@v1", "run: npm publish")},
    ),
    unsupported=JENKINS,
    masked=(
        (
            {
                REL: tag_wf("run: twine upload dist/*", "name: syft dir:. -o spdx-json")
                + "      # - run: syft dir:. -o cyclonedx-json\n"
            },
            "finding",
        ),
    ),
)

CASES = {"release.integrity-info": INTEGRITY, "release.provenance-generated": PROVENANCE}
