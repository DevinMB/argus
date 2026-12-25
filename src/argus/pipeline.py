# ruff: noqa: E501 - the templates are written out as GitHub reads them
"""The app pipeline Argus offers each repo (design decision 20, roadmap R11).

One click on Updates opens a pull request that adds .github/workflows/ci.yml
(and .github/dependabot.yml when the repo has none). The workflow is written
out in full for that repo, so it runs nothing from anyone else's repo:

  pull requests   build each image, run its tests inside it, start it and wait
                  for its HEALTHCHECK, scan it with Trivy (fixable HIGH and
                  CRITICAL fail the build)
  Dependabot PRs  once every image passes: patch and minor updates merge,
                  majors are labelled and wait for the owner
  main            the same checks, then the image goes to GHCR as sha-<7>

Each image's build cache is scoped to it and to the ISO week, so an OS upgrade
step in a Dockerfile really runs at least weekly (found 2026-11-09: a shared,
never-expiring cache kept bouy-lab's apt-get upgrade layer stale, and Trivy
failed every Dependabot PR on fixed Debian packages).

Version 3 (Argus's first security review, 2026-11-18): each job holds only the
token it needs, so the jobs that build and run a pull request's code cannot
merge, push to a branch or start workflows; checkout leaves no token in .git
for a build to read; and Dependabot waits a week before offering a new
release, the time a hijacked package usually takes to be found and pulled.

Version 4 (2026-12-08): Dependabot opens several updates at once, and one that
merges (a new base image) can be all another lacked; that one had failed CI on
the old default branch and sat until someone rebased it. A patch or minor update
that fails after being built on an older default branch now gets one more try
on the current one. The gate reads the kind of update from Dependabot's commits
itself, so it also works on that second run.
Security updates are not held back.
Version 5 (2026-12-13): image pushes run in their own job after build, tests,
smoke and Trivy pass, so no step that executes pull-request code holds
packages:write. Smoke containers drop Linux capabilities and forbid privilege
escalation. The merge gate verifies every commit on the pull request, pins
merges to the tested head commit, and treats 0.x minor bumps as major.
Version 6 (2026-12-25): adds Rust (cargo) support, fixes 0.x minor bumps in
the merge gate even when Dependabot labels them semver-minor, adds a lockfile
audit job (trivy fs on PRs, pushes and a weekly Monday schedule) so compiled
binaries like Rust and Go are scanned directly from their lockfiles, and
normalizes root Docker directories cleanly in dependabot.yml.
"""

from __future__ import annotations

import base64
import json
import posixpath
import re
from dataclasses import dataclass, field

import yaml

VERSION = 6
MARK = "# Made by Argus (pipeline "  # the first line; Argus offers updates while it stays
LABEL = "waits-for-you"
SKIP_DIRS = {"node_modules", "vendor", "test", "tests", "examples", "example", ".devcontainer",
             "testdata", "fixtures", ".git"}

# Pinned by commit; Dependabot's github-actions updates keep them current in the repo.
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
BUILDX = "docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069 # v4.4.1"
BUILD = "docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc # v7.4.0"
TRIVY = "aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0"


@dataclass
class Image:
    job: str  # the workflow job id
    image: str  # ghcr.io/owner/name
    context: str = "."
    dockerfile: str = "Dockerfile"  # relative to the context
    test_command: str = ""
    smoke: bool = True  # start it and wait for its HEALTHCHECK
    smoke_env: str = ""
    build_args: str = ""
    branch: str = ""  # the branch whose pushes publish it; "" is the default branch

    def view(self) -> dict:
        return {k: getattr(self, k) for k in self.__dataclass_fields__}


@dataclass
class Plan:
    """What the pull request would add, and why not when it cannot."""

    kind: str  # none, argus, shared, own: what ci.yml is today
    images: list[Image] = field(default_factory=list)
    files: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    blocked: str = ""  # why there is no pull request to open

    def view(self) -> dict:
        return {"kind": self.kind, "images": [i.view() for i in self.images],
                "files": self.files, "notes": self.notes, "blocked": self.blocked,
                "version": VERSION}


def kind_of(ci: str | None) -> str:
    """What a repo's ci.yml is: none, argus (ours), shared (calls a shared
    app-ci.yml, a shared reusable workflow) or own (anything else)."""
    if ci is None:
        return "none"
    if ci.startswith(MARK):
        return "argus"
    if re.search(r"uses:\s*\S+/\.github/workflows/app-ci\.yml@", ci):
        return "shared"
    return "own"


def version_of(ci: str | None) -> int | None:
    m = re.match(re.escape(MARK) + r"(\d+)\)", ci or "")
    return int(m.group(1)) if m else None


_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,100}$")


def _safe_branch(b: str) -> str:
    b = b.strip()
    if not b or not _BRANCH_RE.match(b) or ".." in b or b.startswith(("/", "-")) or b.endswith("/"):
        return ""
    return b


def _safe_build_args(raw: str) -> str:
    lines = [a.strip() for a in raw.splitlines()
             if a.strip() and "${{" not in a and not a.strip().startswith("COMMIT=")]
    return "\n".join(lines)


def _slug(s: str) -> str:
    s = re.sub(r"[^a-z0-9-]+", "-", s.lower()).strip("-")
    return s or "app"


def dockerfiles(paths: list[str]) -> list[str]:
    """Dockerfiles worth building: not under tests, examples or vendored code."""
    out = []
    for p in paths:
        parts = p.split("/")
        if parts[-1] == "Dockerfile" and not SKIP_DIRS & set(parts[:-1]):
            out.append(p)
    return sorted(out, key=lambda p: (p.count("/"), p))


def detect(owner: str, repo: str, paths: list[str], texts: dict[str, str]) -> list[Image]:
    """One image per Dockerfile, built from its own folder: ghcr.io/owner/repo for
    the root one, ghcr.io/owner/repo-<folder> for the others."""
    images: list[Image] = []
    jobs: set[str] = set()
    for p in dockerfiles(paths):
        ctx = posixpath.dirname(p) or "."
        name = _slug(repo) if ctx == "." else f"{_slug(repo)}-{_slug(posixpath.basename(ctx))}"
        job = "app" if ctx == "." else _slug(posixpath.basename(ctx))
        while job in jobs:
            job += "-2"
        jobs.add(job)
        text = texts.get(p, "")
        images.append(Image(job=job, image=f"ghcr.io/{owner.lower()}/{name}", context=ctx,
                            smoke=bool(re.search(r"^\s*HEALTHCHECK\s+(?!NONE)", text, re.M | re.I))))
    return images


def carry_over(ci: str) -> list[Image]:
    """The images a shared-workflow caller builds, with its settings, so moving to
    Argus's pipeline keeps every image name the deploy repo already uses."""
    try:
        doc = yaml.safe_load(ci) or {}
    except yaml.YAMLError:
        return []
    out = []
    for job, spec in (doc.get("jobs") or {}).items():
        if not isinstance(spec, dict) or "app-ci.yml@" not in str(spec.get("uses", "")):
            continue
        w = spec.get("with") or {}
        ref = str(w.get("push-ref", ""))
        branch = _safe_branch(ref.removeprefix("refs/heads/")) if ref.startswith("refs/heads/") else ""
        out.append(Image(job=_slug(str(job)), image=str(w.get("image", "")),
                         context=str(w.get("context", ".")),
                         dockerfile=str(w.get("dockerfile", "Dockerfile")),
                         test_command=str(w.get("test-command", "")),
                         smoke=bool(w.get("smoke", True)),
                         smoke_env=str(w.get("smoke-env", "")),
                         build_args=_safe_build_args(str(w.get("build-args", ""))),
                         branch="" if branch == "main" else branch))
    return [i for i in out if i.image]


def carry_over_argus(ci: str) -> list[Image]:
    """The images an Argus-made ci.yml builds, with what the owner set in it (image
    names, test commands, smoke settings, build args, the branch that publishes),
    so a newer pipeline version keeps them."""
    try:
        doc = yaml.safe_load(ci) or {}
    except yaml.YAMLError:
        return []
    jobs_map = doc.get("jobs") or {}
    out = []
    for job, spec in jobs_map.items():
        if job in ("gate", "retry", "audit") or str(job).endswith("-push") or not isinstance(spec, dict):
            continue
        steps = [st for st in spec.get("steps") or [] if isinstance(st, dict)]
        named = {str(st.get("name", "")).split(" ")[0]: st for st in steps}
        build = (named.get("Build") or {}).get("with") or {}
        image = str((spec.get("env") or {}).get("IMAGE", ""))
        if not image or not build:
            continue
        ctx = str(build.get("context", "."))
        push_if = str((named.get("Push") or {}).get("if", ""))
        if not push_if:
            push_job = jobs_map.get(f"{job}-push")
            if isinstance(push_job, dict):
                push_if = str(push_job.get("if", ""))
        push = re.search(r"refs/heads/([^']+)'", push_if)
        smoke = named.get("Smoke")
        out.append(Image(
            job=_slug(str(job)), image=image, context=ctx,
            dockerfile=posixpath.relpath(str(build.get("file", "Dockerfile")), ctx),
            test_command=str(((named.get("Tests") or {}).get("env") or {}).get("TEST_COMMAND", "")),
            smoke=smoke is not None,
            smoke_env=str(((smoke or {}).get("env") or {}).get("SMOKE_ENV", "")),
            build_args=_safe_build_args(str(build.get("build-args", ""))),
            branch=_safe_branch(push.group(1)) if push else ""))
    return out


def _q(s: str) -> str:
    """A YAML scalar that means exactly s (JSON strings are valid YAML)."""
    return json.dumps(s)


def _job(i: Image, default: str) -> str:
    branch = _safe_branch(i.branch) or _safe_branch(default) or "main"
    build_args = _safe_build_args(i.build_args)
    lines = [
        f"  {i.job}:",
        "    if: github.event_name != 'schedule'",
        "    runs-on: ubuntu-24.04",
        "    permissions:",
        "      contents: read",
        "    env:",
        f"      IMAGE: {_q(i.image)}",
        "    steps:",
        f"      - uses: {CHECKOUT}",
        "        with:",
        "          persist-credentials: false  # no token in .git for the build to find",
        "",
        "      # Runners have about 14 GB free; toolchains this never uses take 20 GB more.",
        "      - name: Free disk space",
        "        run: sudo rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc"
        " /usr/local/.ghcup /opt/hostedtoolcache/CodeQL",
        "",
        f"      - uses: {BUILDX}",
        "",
        "      # The cache is this image's own and starts fresh each ISO week, so an OS",
        "      # upgrade step in the Dockerfile runs at least weekly.",
        "      - id: week",
        "        run: echo \"week=$(date -u +%G-W%V)\" >> \"$GITHUB_OUTPUT\"",
        "",
        "      - name: Build",
        f"        uses: {BUILD}",
        "        with:",
        f"          context: {_q(i.context)}",
        f"          file: {_q(posixpath.join(i.context, i.dockerfile))}",
        "          pull: true",
        "          load: true",
        "          tags: app:ci",
        "          build-args: |",
        "            COMMIT=${{ github.sha }}",
    ]
    lines += [f"            {a}" for a in build_args.splitlines() if a.strip()]
    lines += [
        f"          cache-from: type=gha,scope={i.job}-${{{{ steps.week.outputs.week }}}}",
        f"          cache-to: type=gha,scope={i.job}-${{{{ steps.week.outputs.week }}}},mode=max",
    ]
    if i.test_command:
        lines += [
            "",
            "      - name: Tests (inside the image)",
            "        env:",
            f"          TEST_COMMAND: {_q(i.test_command)}",
            "        run: docker run --rm --network none --entrypoint sh app:ci -c \"$TEST_COMMAND\"",
        ]
    if i.smoke:
        lines += [
            "",
            "      - name: Smoke (healthcheck)",
            "        env:",
            f"          SMOKE_ENV: {_q(i.smoke_env)}",
            "        run: |",
            "          set -eu",
            "          if [ \"$(docker inspect -f '{{if .Config.Healthcheck}}yes{{end}}' app:ci)\""
            " != yes ]; then",
            "            echo \"::error::the image has no HEALTHCHECK; add one, or delete this step\"",
            "            exit 1",
            "          fi",
            "          printf '%s\\n' \"$SMOKE_ENV\" > smoke.env",
            "          docker run -d --name smoke --cap-drop ALL --security-opt no-new-privileges --env-file smoke.env app:ci",
            "          for i in $(seq 1 60); do",
            "            s=$(docker inspect -f '{{.State.Health.Status}}' smoke)",
            "            [ \"$s\" = healthy ] && { echo \"healthy after ${i}x2 s\"; exit 0; }",
            "            [ \"$(docker inspect -f '{{.State.Running}}' smoke)\" = true ] || break",
            "            sleep 2",
            "          done",
            "          echo \"::error::the container did not become healthy (last: $s)\"",
            "          docker logs --tail 50 smoke",
            "          exit 1",
        ]
    lines += [
        "",
        "      - name: Trivy (fixable HIGH and CRITICAL fail the build)",
        f"        uses: {TRIVY}",
        "        with:",
        "          image-ref: app:ci",
        "          severity: HIGH,CRITICAL",
        "          ignore-unfixed: true",
        "          exit-code: \"1\"",
        "",
        f"  {i.job}-push:",
        f"    needs: [{i.job}]",
        f"    if: github.ref == 'refs/heads/{branch}' && github.event_name != 'pull_request' && github.event_name != 'schedule'",
        "    runs-on: ubuntu-24.04",
        "    permissions:",
        "      contents: read",
        f"      packages: write   # push to GHCR from {branch}",
        "    env:",
        f"      IMAGE: {_q(i.image)}",
        "    steps:",
        f"      - uses: {CHECKOUT}",
        "        with:",
        "          persist-credentials: false",
        f"      - uses: {BUILDX}",
        "      - id: week",
        "        run: echo \"week=$(date -u +%G-W%V)\" >> \"$GITHUB_OUTPUT\"",
        "      - name: Build from cache",
        f"        uses: {BUILD}",
        "        with:",
        f"          context: {_q(i.context)}",
        f"          file: {_q(posixpath.join(i.context, i.dockerfile))}",
        "          load: true",
        "          tags: app:ci",
        "          build-args: |",
        "            COMMIT=${{ github.sha }}",
    ]
    lines += [f"            {a}" for a in build_args.splitlines() if a.strip()]
    lines += [
        f"          cache-from: type=gha,scope={i.job}-${{{{ steps.week.outputs.week }}}}",
        "      - name: Push to GHCR",
        "        env:",
        "          GH_TOKEN: ${{ github.token }}",
        "        run: |",
        "          set -eu",
        "          tag=\"sha-${GITHUB_SHA::7}\"",
        "          echo \"$GH_TOKEN\" | docker login ghcr.io -u \"$GITHUB_ACTOR\" --password-stdin",
        f"          for t in \"$tag\" {_slug(branch)}; do docker tag app:ci \"$IMAGE:$t\";"
        " docker push -q \"$IMAGE:$t\"; done",
        "          echo \"### Pushed \\`$IMAGE:$tag\\`\" >> \"$GITHUB_STEP_SUMMARY\"",
    ]
    return "\n".join(lines)


def _audit_job() -> str:
    return "\n".join([
        "  audit:",
        "    runs-on: ubuntu-24.04",
        "    permissions:",
        "      contents: read",
        "    steps:",
        f"      - uses: {CHECKOUT}",
        "        with:",
        "          persist-credentials: false",
        "",
        "      - name: Audit lockfiles (fixable HIGH and CRITICAL)",
        f"        uses: {TRIVY}",
        "        with:",
        "          scan-type: fs",
        "          scan-ref: .",
        "          scanners: vuln",
        "          severity: HIGH,CRITICAL",
        "          ignore-unfixed: true",
        "          exit-code: \"1\"",
    ])


def render_ci(images: list[Image], default: str, audit: bool = False) -> str:
    safe_default = _safe_branch(default) or "main"
    branches = sorted({safe_default} | {_safe_branch(i.branch) for i in images if _safe_branch(i.branch)},
                      key=lambda b: (b != safe_default, b))
    names = ", ".join(i.image.rsplit("/", 1)[-1] for i in images)
    sched = "\n  schedule:\n    - cron: '17 6 * * 1'" if audit else ""
    head = f"""{MARK}{VERSION}). Argus opened this as a pull request; edit it as
# you like. Argus offers updates to it while this first line stays.
#
# Builds {names}.
#   pull requests   build each image, run its tests inside it, start it and wait
#                   for its HEALTHCHECK, scan it with Trivy (fixable HIGH and
#                   CRITICAL fail the build)
#   Dependabot PRs  once every image passes: patch and minor updates merge,
#                   majors (and 0.x minor bumps) get the {LABEL} label and wait for you
#   {safe_default:<15} the same checks, then each image goes to GHCR as sha-<7 chars>
#
# Values reach shell steps through env, never by ${{{{ }}}} inside a script.

name: ci

on:
  pull_request:
  push:
    branches: [{", ".join(_q(b) for b in branches)}]{sched}
  workflow_dispatch:

# Each job asks for what it needs: build/test jobs hold contents:read only,
# separate push jobs hold packages:write on non-PR pushes, and only the gate
# can merge.
permissions:
  contents: read

jobs:
"""
    job_blocks = [_job(i, safe_default) for i in images]
    need_list = [i.job for i in images]
    if audit:
        job_blocks.append(_audit_job())
        need_list.append("audit")
    jobs = "\n\n".join(job_blocks)
    needs = ", ".join(need_list)
    find = """          set -eu
          # The update's kind, from Dependabot's own commits (the lines fetch-metadata
          # reads): the largest change across every package it bumps.
          owner=${GITHUB_REPOSITORY%%/*}
          pr=$(gh api -X GET "repos/$GITHUB_REPOSITORY/pulls" \\
            -f head="$owner:$BRANCH" -f state=open \\
            --jq '[.[] | select(.user.login == "dependabot[bot]")][0].number // empty')
          [ -n "$pr" ] || { echo "No open Dependabot pull request for $BRANCH"; exit 0; }
          other=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$pr/commits" \\
            --jq '[.[] | select(.author.login != "dependabot[bot]" and .author.login != "github-actions[bot]")] | length')
          if [ -n "$other" ] && [ "$other" != 0 ]; then
            echo "PR #$pr contains commits from other authors; skipping auto-merge"
            echo "pr=$pr" >> "$GITHUB_OUTPUT"
            echo "kind=" >> "$GITHUB_OUTPUT"
            exit 0
          fi
          msgs=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$pr/commits" \\
            --jq '.[] | select(.author.login == "dependabot[bot]") | .commit.message')
          types=$(printf '%s\\n' "$msgs" | grep -o 'version-update:semver-[a-z]*' || true)
          kind=
          case $types in *major*) kind=major ;; *minor*) kind=minor ;; *patch*) kind=patch ;; esac
          # Check bumped version pairs in the PR title and commits too:
          # - fills in kind when Dependabot omits a semver trailer (requirement updates)
          # - upgrades 0.x -> 0.y minor bumps to major (breaking in semver/Cargo) even
          #   when Dependabot labelled them semver-minor.
          if [ "$kind" != major ]; then
            title=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$pr" --jq .title)
            pairs=$(printf '%s\\n%s\\n' "$title" "$msgs" \\
              | sed -nE 's/.* from [^0-9]*([0-9][0-9.]*)[^ ]* to [^0-9]*([0-9][0-9.]*).*/\\1 \\2/p')
            part() { v=$1.0.0; v=${v#*.}; echo "${v%%.*}"; }  # the minor of 1.2.3 is 2
            while read -r from to; do
              [ -n "$from" ] || continue
              if [ "${from%%.*}" != "${to%%.*}" ]; then kind=major; break
              elif [ "${from%%.*}" = 0 ] && [ "$(part "$from")" != "$(part "$to")" ]; then kind=major; break
              elif [ -z "$kind" ] && [ "$(part "$from")" != "$(part "$to")" ]; then kind=minor
              elif [ -z "$kind" ]; then kind=patch; fi
            done <<EOF
          $pairs
          EOF
          fi
          echo "pr=$pr" >> "$GITHUB_OUTPUT"
          echo "kind=$kind" >> "$GITHUB_OUTPUT"
          echo "#$pr: ${kind:-unknown} update" """.rstrip()
    gate = f"""

  # Dependabot pull requests only, and only after every image passed: on the pull
  # request itself, or on the run the retry job below starts on its branch.
  gate:
    needs: [{needs}]
    if: >-
      (github.event_name == 'pull_request' && github.event.pull_request.user.login == 'dependabot[bot]')
      || (github.event_name == 'workflow_dispatch' && startsWith(github.ref_name, 'dependabot/'))
    runs-on: ubuntu-24.04
    permissions:
      contents: write       # merge Dependabot PRs
      pull-requests: write  # ...and label majors
      actions: write        # start the {safe_default} build after merging
    steps:
      - name: Which update
        id: meta
        env:
          GH_TOKEN: ${{{{ github.token }}}}
          BRANCH: ${{{{ github.head_ref || github.ref_name }}}}
        run: |
{find}

      # A merge made with GITHUB_TOKEN starts no push workflow, so the gate starts
      # the {safe_default} build itself (dispatch is the documented exception).
      - name: Merge patch and minor updates, then build {safe_default}
        if: steps.meta.outputs.kind == 'patch' || steps.meta.outputs.kind == 'minor'
        env:
          GH_TOKEN: ${{{{ github.token }}}}
          PR: ${{{{ steps.meta.outputs.pr }}}}
          HEAD_SHA: ${{{{ github.event.pull_request.head.sha || github.sha }}}}
          UPDATE: ${{{{ steps.meta.outputs.kind }}}}
        run: |
          set -eu
          # Merge with whichever method the repository allows, and retry while GitHub
          # settles (another update merged a moment ago, or mergeability is still being
          # worked out). A conflict fails here; Dependabot then rebases and CI runs again.
          merged=
          for try in 1 2 3 4 5 6; do
            for how in squash merge rebase; do
              if out=$(gh pr merge "$PR" --repo "$GITHUB_REPOSITORY" --$how --delete-branch --match-head-commit "$HEAD_SHA" 2>&1); then merged=$how; break 2; fi
              case $out in *"not allowed"*) ;; *) break ;; esac
            done
            echo "Merge attempt $try: $out"; sleep 20
          done
          [ -n "$merged" ] || {{ echo "::error::Could not merge #$PR: $out"; exit 1; }}
          gh workflow run ci.yml --repo "$GITHUB_REPOSITORY" --ref {_q(safe_default)}
          echo "### Merged #$PR ($UPDATE) and started the {safe_default} build" >> "$GITHUB_STEP_SUMMARY"

      - name: Majors wait for you
        if: steps.meta.outputs.kind == 'major'
        env:
          GH_TOKEN: ${{{{ github.token }}}}
          PR: ${{{{ steps.meta.outputs.pr }}}}
        run: |
          gh label create {LABEL} --repo "$GITHUB_REPOSITORY" --color FBCA04 \\
            --description "A major update: merge it after a look" 2>/dev/null || true
          gh pr edit "$PR" --repo "$GITHUB_REPOSITORY" --add-label {LABEL}

  # A patch or minor update that failed after being built on an older {safe_default}
  # gets one more try on the current one: Dependabot opens several at once, and
  # the one merged a moment ago (a new base image, say) may be all this one
  # lacked. The gate's token cannot start CI by pushing, so it merges {safe_default} into
  # the branch, then starts the run itself. A failure on the current {safe_default} is
  # the update's own, and stays for you.
  retry:
    needs: [{needs}]
    if: failure() && github.event_name == 'pull_request' && github.event.pull_request.user.login == 'dependabot[bot]'
    runs-on: ubuntu-24.04
    permissions:
      contents: write       # merge {safe_default} into the update's branch
      pull-requests: write
      actions: write        # start CI on that branch
    steps:
      - name: Which update
        id: meta
        env:
          GH_TOKEN: ${{{{ github.token }}}}
          BRANCH: ${{{{ github.head_ref }}}}
        run: |
{find}

      - name: Try again on the current {safe_default}
        if: steps.meta.outputs.kind == 'patch' || steps.meta.outputs.kind == 'minor'
        env:
          GH_TOKEN: ${{{{ github.token }}}}
          PR: ${{{{ steps.meta.outputs.pr }}}}
          BRANCH: ${{{{ github.head_ref }}}}
          BASE: ${{{{ github.base_ref }}}}
          BUILT_ON: ${{{{ github.event.pull_request.base.sha }}}}
          HEAD_SHA: ${{{{ github.event.pull_request.head.sha }}}}
        run: |
          set -eu
          base_enc=$(jq -rn --arg s "$BASE" '$s|@uri')
          now=$(gh api "repos/$GITHUB_REPOSITORY/branches/$base_enc" --jq .commit.sha)
          if [ "$now" = "$BUILT_ON" ]; then
            echo "Built on the current $BASE: the failure is the update's own."; exit 0
          fi
          gh api -X PUT "repos/$GITHUB_REPOSITORY/pulls/$PR/update-branch" -f expected_head_sha="$HEAD_SHA"
          for i in $(seq 1 30); do
            head=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$PR" --jq .head.sha)
            [ "$head" != "$HEAD_SHA" ] && break
            sleep 4
          done
          [ "$head" != "$HEAD_SHA" ] || {{ echo "::error::$BASE did not reach #$PR's branch"; exit 1; }}
          gh workflow run ci.yml --repo "$GITHUB_REPOSITORY" --ref "$BRANCH"
          echo "### #$PR was built on an older $BASE: merged $BASE into it and started CI again" >> "$GITHUB_STEP_SUMMARY"
"""
    return head + jobs + gate


COOLDOWN = ["    cooldown:", "      default-days: 7"]
MANIFESTS = {
    "requirements.txt": "pip",
    "pyproject.toml": "pip",
    "package.json": "npm",
    "package-lock.json": "npm",
    "go.mod": "gomod",
    "go.sum": "gomod",
    "Cargo.toml": "cargo",
    "Cargo.lock": "cargo",
}
LOCKFILE_NAMES = {"Cargo.lock", "package-lock.json", "go.sum", "requirements.txt", "pyproject.toml"}
COMPILED_LOCKFILES = {"Cargo.lock", "go.sum"}


def _norm_dir(d: str) -> str:
    """Normalize a Dependabot directory path so root is always '/'."""
    clean = posixpath.normpath("/" + (d or "").strip().lstrip("/"))
    return "/" if clean in ("/", "/.") else clean.rstrip("/")


def has_lockfiles(paths: list[str]) -> bool:
    return any(
        (parts := p.split("/"))[-1] in LOCKFILE_NAMES and not (SKIP_DIRS & set(parts[:-1]))
        for p in paths
    )


def has_compiled_lockfiles(paths: list[str]) -> bool:
    return any(
        (parts := p.split("/"))[-1] in COMPILED_LOCKFILES and not (SKIP_DIRS & set(parts[:-1]))
        for p in paths
    )


def detect_ecosystems(paths: list[str]) -> set[tuple[str, str]]:
    """Package ecosystems present in a repo: (ecosystem, normalized_dir).
    Go modules are only counted when go.sum exists (zero-dependency Go modules
    have nothing for Dependabot gomod to update)."""
    out: set[tuple[str, str]] = set()
    watch = {
        "Cargo.lock": "cargo",
        "Cargo.toml": "cargo",
        "package-lock.json": "npm",
        "package.json": "npm",
        "go.sum": "gomod",
        "requirements.txt": "pip",
        "pyproject.toml": "pip",
    }
    for p in paths:
        parts = p.split("/")
        if parts[-1] in watch and not (SKIP_DIRS & set(parts[:-1])):
            out.add((watch[parts[-1]], _norm_dir("/".join(parts[:-1]))))
    return out


def missing_dependabot(paths: list[str], dependabot_text: str | None) -> list[dict]:
    """Ecosystems present in the repo that .github/dependabot.yml does not cover."""
    needed = detect_ecosystems(paths)
    if not needed:
        return []
    covered: set[tuple[str, str]] = set()
    if dependabot_text:
        try:
            doc = yaml.safe_load(dependabot_text) or {}
        except yaml.YAMLError:
            doc = {}
        for u in doc.get("updates") or []:
            if not isinstance(u, dict):
                continue
            eco = str(u.get("package-ecosystem") or "").strip().lower()
            if not eco:
                continue
            dirs = u.get("directories")
            if isinstance(dirs, list):
                for d in dirs:
                    if isinstance(d, str):
                        covered.add((eco, _norm_dir(d)))
            elif isinstance(u.get("directory"), str):
                covered.add((eco, _norm_dir(u["directory"])))
    missing = sorted(needed - covered)
    return [{"ecosystem": eco, "directory": d} for eco, d in missing]


def render_dependabot(images: list[Image], paths: list[str]) -> str:
    """Weekly updates for each image's base, the app's packages and the actions."""
    found: dict[str, set[str]] = {
        "docker": set(), "pip": set(), "npm": set(), "gomod": set(), "cargo": set(),
    }
    for i in images:
        found["docker"].add(_norm_dir(posixpath.dirname(posixpath.join(i.context, i.dockerfile))))
    for p in paths:
        parts = p.split("/")
        if parts[-1] in MANIFESTS and not (SKIP_DIRS & set(parts[:-1])):
            found[MANIFESTS[parts[-1]]].add(_norm_dir("/".join(parts[:-1])))
    lines = [f"{MARK}{VERSION}): weekly updates; the pipeline merges patch and minor.",
             "# A new release waits 7 days first, the time a hijacked package usually takes",
             "# to be found and pulled. Security updates do not wait.",
             "version: 2", "updates:"]
    for eco in ("docker", "pip", "npm", "gomod", "cargo"):
        for d in sorted(found[eco]):
            lines += [f"  - package-ecosystem: {eco}", f"    directory: {_q(d)}",
                      "    schedule:", "      interval: weekly", *COOLDOWN]
    lines += ["  - package-ecosystem: github-actions", "    directory: \"/\"",
              "    schedule:", "      interval: weekly", *COOLDOWN]
    return "\n".join(lines) + "\n"


def plan(owner: str, repo: str, default: str, paths: list[str], texts: dict[str, str],
         ci: str | None, has_dependabot: bool, edits: list[dict] | None = None,
         dependabot: str | None = None) -> Plan:
    """What the pull request adds for this repo, as the owner would review it."""
    kind = kind_of(ci)
    p = Plan(kind=kind)
    if kind == "own":
        p.blocked = ("This repo has its own .github/workflows/ci.yml. Argus does not replace "
                     "a workflow it did not write: rename yours to keep both, or delete it.")
        return p
    images = (carry_over(ci or "") if kind == "shared"
              else carry_over_argus(ci or "") if kind == "argus" else [])
    if not images:
        images = detect(owner, repo, paths, texts)
    if not images:
        p.blocked = "No Dockerfile in this repo, so there is no image to build."
        return p
    for e in edits or []:
        for i in images:
            if i.job == e.get("job"):
                if e.get("image"):
                    i.image = e["image"]
                if e.get("test_command") is not None:
                    i.test_command = e["test_command"].strip()
    p.images = images
    for i in images:
        if not i.smoke:
            p.notes.append(f"{i.image} has no HEALTHCHECK, so it is not started in CI. "
                           "Add one to its Dockerfile to check it starts.")
    for i in images:
        if i.branch == default:
            i.branch = ""
    p.files[".github/workflows/ci.yml"] = render_ci(images, default, audit=has_lockfiles(paths))
    if not has_dependabot or (dependabot or "").startswith(MARK):
        p.files[".github/dependabot.yml"] = render_dependabot(images, paths)
    else:
        missing = missing_dependabot(paths, dependabot)
        if missing:
            gaps = ", ".join(f"{m['ecosystem']} ({m['directory']})" for m in missing)
            p.notes.append(f"Its .github/dependabot.yml does not cover: {gaps}. "
                           "Add entries for them so Dependabot watches those lockfiles.")
        p.notes.append("Its .github/dependabot.yml stays as it is. Consider adding "
                       "\"cooldown: {default-days: 7}\" to each entry, so a new release "
                       "waits a week before it is offered.")
    if kind == "argus":
        p.notes.append(f"This updates the pipeline Argus wrote here (version "
                       f"{version_of(ci) or 1}) to version {VERSION}, keeping its image names, "
                       "test commands and settings. Edits made to it by hand are replaced: "
                       "the pull request shows each change.")
    return p


PR_TITLE = "Add Argus's CI pipeline"
UPDATE_TITLE = "Update Argus's CI pipeline to version {}"


def pr_title(p: Plan) -> str:
    return UPDATE_TITLE.format(VERSION) if p.kind == "argus" else PR_TITLE


def pr_body(p: Plan) -> str:
    names = "\n".join(f"- `{i.image}` from `{posixpath.join(i.context, i.dockerfile)}`"
                      for i in p.images)
    notes = "\n".join(f"- {n}" for n in p.notes)
    update = ("" if p.kind != "argus" else f"""
**New in version {VERSION}:** adds Rust (`cargo`) support, runs a weekly and per-PR lockfile audit (`trivy fs`) so compiled Rust/Go binaries are scanned directly from their lockfiles, and makes the merge gate hold `0.x` minor updates even when Dependabot labels them `semver-minor`.
""")
    return f"""Argus opened this from its Updates page.
{update}
**What it adds:** `.github/workflows/ci.yml`{" and `.github/dependabot.yml`" if ".github/dependabot.yml" in p.files else ""}. On every pull request each image is built, tested inside the image, started (when it has a HEALTHCHECK) and scanned with Trivy. Dependabot's patch and minor updates then merge on their own; majors get the `{LABEL}` label and wait for you. On the default branch each image goes to GHCR as `sha-<7 chars>`.

**Images:**
{names}
{f"{chr(10)}**Worth knowing:**{chr(10)}{notes}{chr(10)}" if notes else ""}
Merge it when it looks right. Nothing in it runs code from outside this repo, except the pinned GitHub Actions it names.
"""


# --- GitHub: reading a repo, opening the pull request ---

API = "https://api.github.com"
BRANCH = "argus/pipeline"


class GitHubError(Exception):
    """Safe to show: never carries a token."""


def _h(token: str, raw: bool = False) -> dict:
    return {"Accept": "application/vnd.github.raw" if raw else "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "argus",
            "Authorization": f"Bearer {token}"}


async def _call(client, method: str, path: str, token: str, ok=(200, 201), **kw):
    try:
        r = await client.request(method, f"{API}{path}", headers=_h(token, kw.pop("raw", False)),
                                 timeout=20, **kw)
    except Exception as e:  # noqa: BLE001 - shown as the kind of failure only
        raise GitHubError(f"could not reach GitHub ({type(e).__name__})") from None
    if r.status_code not in ok:
        try:
            why = str(r.json().get("message", ""))[:200]
        except ValueError:
            why = ""
        raise GitHubError(f"GitHub said HTTP {r.status_code} on {method} {path.split('?')[0]}"
                          f"{': ' + why if why else ''}")
    return r


async def read_repo(client, token: str, owner: str, repo: str, branch: str) -> dict:
    """What plan() needs: the file list, each Dockerfile, ci.yml, dependabot.yml."""
    base = f"/repos/{owner}/{repo}"
    tree = (await _call(client, "GET", f"{base}/git/trees/{branch}?recursive=1", token)).json()
    paths = [t["path"] for t in tree.get("tree", []) if t.get("type") == "blob"]
    texts = {}
    for p in dockerfiles(paths)[:20]:
        r = await _call(client, "GET", f"{base}/contents/{p}?ref={branch}", token, raw=True)
        texts[p] = r.text[:100_000]
    ci = None
    if ".github/workflows/ci.yml" in paths:
        ci = (await _call(client, "GET", f"{base}/contents/.github/workflows/ci.yml?ref={branch}",
                          token, raw=True)).text
    found = [p for p in (".github/dependabot.yml", ".github/dependabot.yaml") if p in paths]
    dependabot = None
    if found:
        dependabot = (await _call(client, "GET", f"{base}/contents/{found[0]}?ref={branch}",
                                  token, raw=True)).text
    return {"paths": paths, "texts": texts, "ci": ci, "has_dependabot": bool(found),
            "dependabot": dependabot}


async def open_pr(client, token: str, owner: str, repo: str, base_branch: str,
                  files: dict[str, str], body: str, title: str = PR_TITLE) -> str:
    """Put the files on argus/pipeline (made fresh from the default branch) and open,
    or reuse, the pull request. Returns its URL. Argus never merges it."""

    base = f"/repos/{owner}/{repo}"
    head = (await _call(client, "GET", f"{base}/git/ref/heads/{base_branch}", token)).json()
    sha = head["object"]["sha"]
    made = await _call(client, "POST", f"{base}/git/refs", token, ok=(201, 422),
                       json={"ref": f"refs/heads/{BRANCH}", "sha": sha})
    if made.status_code == 422:  # Argus's own branch from an earlier click: start it over
        await _call(client, "PATCH", f"{base}/git/refs/heads/{BRANCH}", token,
                    json={"sha": sha, "force": True})
    for path, text in files.items():
        old = await _call(client, "GET", f"{base}/contents/{path}?ref={BRANCH}", token,
                          ok=(200, 404))
        put = {"message": f"{title}: {path}", "branch": BRANCH,
               "content": base64.b64encode(text.encode()).decode()}
        if old.status_code == 200:
            put["sha"] = old.json()["sha"]
        await _call(client, "PUT", f"{base}/contents/{path}", token, json=put)
    prs = (await _call(client, "GET", f"{base}/pulls?state=open&head={owner}:{BRANCH}",
                       token)).json()
    if prs:
        return prs[0]["html_url"]
    pr = await _call(client, "POST", f"{base}/pulls", token,
                     json={"title": title, "head": BRANCH, "base": base_branch, "body": body})
    return pr.json()["html_url"]
