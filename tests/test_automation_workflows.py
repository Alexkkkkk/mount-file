"""Offline regression tests for the safety contracts of repository automation.

The actual GitHub Actions schema is validated separately with actionlint.
These assertions protect the security conditions from accidental removal.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def workflow(name):
    return (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")


def test_native_read_evidence_help_is_dependency_light(tmp_path):
    script = ROOT / "scripts" / "native_read_evidence.py"
    environment = os.environ.copy()
    environment.pop("PYTHONPATH", None)
    result = subprocess.run(
        [sys.executable, str(script), "--help"],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "--json-out" in result.stdout


def test_autosync_requires_successful_verification_and_manual_request():
    text = workflow("mfsync-sync.yml")
    assert "  workflow_dispatch:" in text
    assert "needs: verify" in text
    assert "python tools/mfsync.py scan --all" in text
    assert "python tools/mfsync.py check --strict" in text
    assert "always()" not in text.split("runs-on:", 1)[0]
    assert "repository-maintenance-write" in text


def test_manual_sync_inputs_are_environment_data_not_shell_source():
    text = workflow("mfsync-sync.yml")
    assert "MESSAGE: ${{ inputs.message }}" in text
    assert "MODE: ${{ inputs.mode }}" in text
    assert 'MESSAGE="${{ ' not in text
    assert 'MODE="${{ ' not in text
    assert "[skip ci]" not in text
    assert "  autosync:" not in workflow("mfsync.yml")


def test_branch_hygiene_is_scheduled_read_only_and_manual_fail_closed():
    text = workflow("branch-hygiene.yml")
    assert "schedule:" in text
    assert "workflow_dispatch:" in text
    assert "contents: read" in text
    assert "pull-requests: read" in text
    assert "scripts/branch_hygiene.py" in text
    assert "fail_on_stale" in text
    assert "deletes_branches" not in text
    assert "git push" not in text


def test_release_calculation_is_gated_on_trusted_main_ci():
    text = workflow("version-bump.yml")
    assert "workflow_run:" in text
    assert "workflow_run.conclusion == 'success'" in text
    assert "workflow_run.event == 'push'" in text
    assert "workflow_run.head_branch == 'main'" in text
    assert "workflow_run.head_repository.full_name == github.repository" in text
    assert "ref: main" in text
    assert "ref: ${{ github.event.workflow_run.head_sha }}" not in text
    assert "CI-Gate" in text
    assert '"$SHA" != "$TESTED_SHA"' in text
    assert 'scripts/stamp_version.py "$TAG" --check' in text
    # A bump must regenerate every file that quotes the version, otherwise the
    # release PR reddens test_replay_slice_sync and the strict slice gate.
    assert "python scripts/generate_readme.py" in text
    assert "scripts/replay_slice_sync.py --write --branch main" in text
    assert "docs/replay-acceptance.json" in text
    assert "git push --force" not in text


def test_ci_gate_accounts_for_every_build_and_test_stage():
    text = workflow("ci.yml").split("  ci-gate:", 1)[1]
    assert "name: CI-Gate" in text
    assert "always()" in text
    assert "if: ${{ always() }}" in text
    for job in (
        "tests",
        "ubuntu-py312-compat",
        "integration",
        "build",
        "gui-import",
        "gui",
        "ai-safety",
        # E2 (#510): status drift must tear the aggregate gate, not only its
        # own separate required context.
        "repo-status-verify",
    ):
        assert f"needs.{job}.result" in text
    assert "REPO_STATUS: ${{ needs.repo-status-verify.result }}" in text
    assert '"$REPO_STATUS"' in text
    assert "exit 1" in text


def test_ci_evidence_passes_only_platform_local_adapter_artifacts():
    text = workflow("ci.yml")
    evidence = text.split("      - name: Emit cross-platform evidence reports", 1)[1]
    evidence = evidence.split("      - name: Emit Linux NTFS replay evidence", 1)[0]
    assert "set -euo pipefail" in evidence
    assert (
        "adapter_args+=(--windows-installer-evidence windows-installer-evidence.json)"
        in evidence
    )
    assert (
        "adapter_args+=(--macos-adapter-evidence macos-adapter-evidence.json)"
        in evidence
    )
    assert '"${adapter_args[@]}"' in evidence
    # A Linux/macOS runner must not receive a Windows-only path by default.
    assert "macOS_ARG" not in evidence


def test_self_healing_never_checks_out_fork_pr_code_with_secrets():
    text = workflow("self-heal.yml")
    assert "vars.ENABLE_AI_AUTOMATION == 'true'" in text
    assert "workflow_run.event == 'push'" in text
    assert "workflow_run.head_branch == 'main'" in text
    assert "workflow_run.head_repository.full_name == github.repository" in text
    assert "ref: main" in text


def test_auto_merge_requires_trust_label_head_match_and_all_gates():
    text = workflow("auto-merge.yml")
    assert (
        "pr.head.repo?.full_name === `${context.repo.owner}/${context.repo.repo}`"
        in text
    )
    assert "label.name === 'auto-merge'" in text
    assert "author_association" in text
    assert "steps.eligibility.outputs.eligible == 'true'" in text
    assert '--match-head-commit "$EXPECTED_SHA"' in text
    assert "--admin" not in text
    assert "gh pr review --approve" not in text
    for name in (
        "CI-Gate",
        "quality-gate",
        "security-gate",
        "dependency-review",
        "Verify (status, secrets, versions, tests)",
    ):
        assert name in text


def test_release_checks_both_platform_version_stamping_and_failed_upload():
    text = workflow("release.yml")
    assert "python scripts/stamp_version.py $env:TAG" in text
    assert 'python scripts/stamp_version.py "$TAG"' in text
    assert 'gh release view "$TAG" --repo "$GITHUB_REPOSITORY"' in text
    assert "needs.build.result == 'success'" in text
    assert "needs.unix.result == 'success'" in text
    assert "Verify all required platform binaries and checksums" in text
    for asset in (
        "MountFile.exe",
        "MountFile-win10-x64.exe",
        "MountFile-linux-x86-64",
        "MountFile-macos-arm64",
    ):
        assert asset in text
    assert "UPLOADED=false" in text
    assert 'if [ "$UPLOADED" != true ]' in text
    assert '"$asset.sha256"' in text


def test_all_third_party_actions_are_pinned_to_full_revisions():
    workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    uses = []
    for path in workflows:
        uses.extend(
            re.findall(
                r"uses:\s+([\w.-]+/[\w.-]+)@([^\s#]+)", path.read_text(encoding="utf-8")
            )
        )
    assert uses
    assert all(re.fullmatch(r"[0-9a-f]{40}", revision) for _, revision in uses)


def test_autofix_does_not_remove_reexports_or_publish_untested_changes():
    text = workflow("autofix.yml")
    assert "ruff check --fix" not in text
    assert "isort mountfile tests main.py" in text
    assert "black mountfile tests main.py" in text
    assert "--line-length" not in text
    assert "--target-version" not in text
    assert "python -m pytest tests/ -q" in text
    assert text.index("python -m pytest tests/ -q") < text.index("gh pr create")
    assert "--label auto-merge" in text


def test_chatops_reuses_ci_gated_release_pipeline():
    text = workflow("chatops.yml")
    assert "comment.author_association" in text
    assert "BODY: ${{ github.event.comment.body }}" in text
    assert "gh workflow run version-bump.yml" in text
    assert "gh workflow run autofix.yml" in text
    assert "gh workflow run mfsync.yml" in text
    assert "git tag " not in text
    assert "x-access-token:" not in text


def test_merged_release_pr_reuses_push_ci_before_fallback_dispatch():
    text = workflow("version-bump.yml")
    assert "types: [closed]" in text
    assert "github.event.pull_request.merged == true" in text
    assert "head.ref, 'automation/release-'" in text
    assert '--commit "$MERGED_SHA"' in text
    assert 'select(.event == "push")' in text
    assert "No push CI appeared" in text
    assert "gh workflow run ci.yml" in text
    assert "workflow_run.event == 'workflow_dispatch'" in text
    assert "--label auto-merge" in text


def test_mfsync_is_the_only_parity_and_secret_pr_gate():
    assert not (ROOT / ".github" / "workflows" / "sync-guard.yml").exists()
    text = workflow("mfsync.yml")
    assert "branches: [main]" in text
    assert "pull_request:" in text
    assert "python tools/mfsync.py scan --all" in text
    assert "python tools/mfsync.py check --strict" in text


def test_quality_is_a_lint_gate_and_ci_owns_test_execution():
    text = workflow("quality.yml")
    assert "  test:" not in text
    # quality-gate is a blocking fan-in: lint plus the uv.lock freshness gate.
    assert "needs: [lint, lockfile]" in text
    assert "  lockfile:" in text
    assert "uv lock --check" in text
    assert "needs.test.result" not in text


def test_scheduled_failure_matrix_covers_phase_and_mft_regressions():
    text = workflow("failure-matrix.yml")
    assert "cron: '0 1 * * *'" in text
    for test_file in (
        "tests/test_ext4_write_phase_injection.py",
        "tests/test_ntfs_native_write_phase_injection.py",
        "tests/test_ntfs_write_phase_injection.py",
        "tests/test_ntfs_mft_allocation.py",
        "tests/test_ntfs_mft_wiring.py",
    ):
        assert test_file in text
    assert "--junitxml=failure-matrix.xml" in text
    assert "--validate failure-matrix.json" in text


def test_status_sync_validates_instead_of_rewriting_the_pull_request_head():
    """A write-back commit carrying "[skip ci]" left the PR head without checks."""
    text = workflow("status-sync.yml")
    assert "pull_request_target:" in text
    assert "python scripts/sync_repository_status.py" in text
    assert "python scripts/generate_readme.py" in text
    assert "python scripts/verify_generated_status.py" in text
    assert "--repo-root /tmp/mountfile-pr" in text
    assert "no PR Python code is executed" in text
    assert "git push" not in text
    assert "git commit" not in text
    assert "[skip ci]" not in text
    assert "Verify committed status data" in text
    assert "permissions:\n  contents: read" in text
    assert not (ROOT / ".github" / "workflows" / "readme-sync.yml").exists()


def test_status_sync_fails_when_generated_readme_is_stale():
    text = workflow("status-sync.yml")
    assert "Generated README block is stale" in text
    assert "exit 1" in text
    assert "::error file=README.md::" in text
    assert "::warning file=README.md::" not in text


def test_release_assets_and_production_deploy_have_one_owner_each():
    deploy = workflow("deploy.yml")
    release = workflow("release.yml")
    assert "tags: ['v*']" not in deploy
    assert "gh release create" not in deploy
    assert "gh release upload" not in deploy
    assert "source_ref" in deploy
    assert "gh workflow run deploy.yml" in release


def test_manual_publish_paths_are_limited_to_trusted_refs():
    docker = workflow("docker-publish.yml")
    docs = workflow("docs-deploy.yml")
    assert "workflow_dispatch:" in docker
    assert "ref: main" in docker
    assert "group: ghcr-mountfile-latest" in docker
    assert "type=ref,event=tag" not in docker
    assert "push:" in docs and "branches: [main]" in docs
    assert "ref: main" in docs
    assert "pages: write" in docs
    assert "pull_request:" not in docs
    assert "  publish:" not in workflow("docker.yml")
    assert "  deploy:" not in workflow("docs.yml")


def test_nightly_build_is_a_dedicated_job_in_main_ci():
    assert not (ROOT / ".github" / "workflows" / "nightly.yml").exists()
    text = workflow("ci-nightly.yml")
    ci = workflow("ci.yml")
    assert "cron: '0 3 * * *'" in text
    assert "name: Nightly Windows test and build" in text
    assert "schedule:" in text
    assert "pull_request:" not in text
    assert "schedule:" not in ci


def test_codeql_uses_expected_workflow_path_with_narrow_permissions():
    text = workflow("codeql.yml")
    analyze = text.split("  analyze:", 1)[1]
    assert "name: CodeQL" in text
    assert "name: analyze" in analyze
    assert "github/codeql-action/init@" in analyze
    assert "github/codeql-action/analyze@" in analyze
    assert "security-events: write" in analyze
    assert "security-events: write" not in text.split("jobs:", 1)[0]
    security = workflow("security.yml")
    assert "  analyze:" not in security
    assert "security-events: write" not in security


def test_ci_preserves_protected_main_status_contexts_without_duplicate_test_runs():
    ci = workflow("ci.yml")
    # The required contexts are emitted by the setup-matrix JSON (fast tier on
    # PRs/merge-group, full 3x3 on main pushes) rather than a static YAML matrix.
    for context in ("test (3.11)", "test (3.12)"):
        assert f'"check_name":"{context}"' in ci
    assert "name: Tests (ubuntu-latest, py3.12)" in ci
    assert "name: gui smoke test (offscreen)" in ci
    assert "TEST_MATRIX_RESULT: ${{ needs.tests.result }}" in ci
    assert "if [ \"$TEST_MATRIX_RESULT\" != 'success' ]" in ci
    assert "  build:\n    if: ${{ always() }}" in ci
    assert "  gui-import:\n    if: ${{ always() }}" in ci
    assert "schedule:" not in ci
    security = workflow("security.yml")
    assert "  security-gate:\n    name: security-gate" in security


def test_ci_full_tier_and_status_gate_cover_issue_595_contract():
    ci = workflow("ci.yml")
    status_sync = workflow("status-sync.yml")

    # The expensive macOS evidence is intentionally a main-push/full-tier
    # concern, while PRs retain the Linux+Windows fast tier.
    assert '"os":"macos-latest","python":"3.12"' in ci
    assert "MOUNTFILE_EXPECTED_PLATFORMS" in ci
    assert "'linux,windows,macos'" in ci

    # Status synchronization must validate PR data from a trusted workflow
    # without writing to the PR branch. The required protected context is
    # emitted by repo-status-verify in ci.yml, not by a write-back workflow.
    assert "pull_request_target:" in status_sync
    assert "name: Verify (status, secrets, versions, tests)" in ci
    assert "git push" not in status_sync
    assert "git commit" not in status_sync

    # E2 (#510), strict-slice gate: PR-side verify pins the slice header to
    # the PR tree (version is blocking, gitless unpacking keeps existence
    # advisory by design), and main pushes additionally run the strict gate,
    # where unresolvable slice branch/commit become blocking failures.
    assert "scripts/replay_slice_sync.py" in status_sync
    assert "--check --strict" in status_sync
    assert "if: github.event_name != 'pull_request_target'" in status_sync


def test_workflow_quality_validation_is_integrity_checked():
    text = workflow("quality.yml")
    assert "actionlint" in text
    assert "sha256sum --check" in text
    assert "collected no tests" not in text


def test_ci_guardian_deduplicates_incidents_and_closes_on_recovery():
    text = workflow("ci-guardian.yml")
    assert "workflow_run:" in text
    assert "issues.create" in text
    assert "ci-failure" in text
    assert "issues.update" in text
    assert "if (conclusion === 'cancelled')" in text
    assert "conclusion === 'failure' || conclusion === 'timed_out'" in text
    assert "does not modify source code" in text


def test_external_mirror_is_opt_in_and_verifies_remote_refs():
    text = workflow("mirror.yml")
    assert "vars.MIRROR_ENABLED == 'true'" in text
    assert "github.ref == 'refs/heads/main'" in text
    assert "MIRROR_TOKEN: ${{ secrets.MIRROR_TOKEN }}" in text
    assert "MIRROR_REPOSITORY: ${{ vars.MIRROR_REPOSITORY }}" in text
    assert "https://x-access-token:${MIRROR_TOKEN}@" in text
    assert "persist-credentials: false" in text
    assert "DRY_RUN" in text
    assert "git push mirror --tags" not in text
    assert 'git push mirror "$1:$2"' in text
    assert "--force" not in text
    assert "pull-requests: write" not in text


def test_security_audit_is_blocking_and_self_heal_is_pr_only():
    security = workflow("security.yml")
    self_heal = workflow("self-heal.yml")
    assert "name: security-gate" in security
    assert "needs: [dependency-review, pip-audit]" in security
    assert "needs: [analyze, dependency-review, pip-audit]" not in security
    assert "github.event_name != 'workflow_dispatch'" not in security
    assert "continue-on-error: true" not in security
    assert "pip-audit -r requirements.txt --desc on || true" not in security
    assert "pip-audit -r requirements-win7.txt --desc on || true" not in security
    assert 'AUTO_APPROVE_PATCHES: "false"' in self_heal


def test_unified_sync_gates_writes_behind_the_reusable_verify_and_serializes():
    text = workflow("sync.yml")
    assert "uses: ./.github/workflows/mfsync.yml" in text
    assert "needs: [verify]" in text
    assert "repository-maintenance-write" in text
    assert "python tools/mfsync.py sync" in text
    assert 'MESSAGE="${{ ' not in text
    assert "git push" not in text
    assert "[skip ci]" not in text
    assert "contents: write" in text
    # within the jobs section, the verify-gate comes before the serialized
    # write pool reference: writes only after checks
    jobs_text = text.split("jobs:", 1)[1]
    assert jobs_text.index("uses: ./.github/workflows/mfsync.yml") < jobs_text.index(
        "repository-maintenance-write"
    )


def test_unified_sync_schedule_is_read_only_and_write_modes_are_explicit():
    text = workflow("sync.yml")
    assert "schedule:" in text
    # the writing job runs only on an explicit request with mode=commit|pr
    assert "github.event_name == 'workflow_dispatch'" in text
    assert "github.event_name == 'repository_dispatch'" in text
    assert "github.event_name == 'workflow_call'" in text
    # scheduled runs never write: verify-only
    assert "github.event_name == 'schedule'" not in text
    assert "issues: write" in text


def _pytest_running_workflows():
    for path in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        if "python -m pytest" in text:
            yield path.name, text


def test_pytest_hang_guard_is_declared_and_actually_installed():
    """A declared ``timeout`` ini option needs the pytest-timeout plugin.

    pyproject.toml pins ``timeout``/``timeout_method`` so that one hanging test
    fails by itself instead of burning the whole job budget. pytest does not
    enforce that: without the plugin it only warns
    "Unknown config option: timeout" and silently drops the guard, so a workflow
    that installs a hand-written pip list instead of the shared test stack loses
    the protection while still looking green. Every workflow that runs pytest
    must therefore pull the plugin from the shared action or install it itself.
    """

    config = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "timeout = 120" in config
    assert 'timeout_method = "thread"' in config

    reviewed = []
    unprotected = []
    for name, text in _pytest_running_workflows():
        reviewed.append(name)
        if "pytest-timeout" in text:
            continue
        if "./.github/actions/python-test-env" in text:
            continue
        if (
            "./.github/actions/setup-python-env" in text
            and "install-test-stack: 'false'" not in text
        ):
            continue
        unprotected.append(name)
    # The guard is only meaningful if it actually covers real pytest jobs.
    assert {"ci.yml", "ci-nightly.yml", "release.yml", "autofix.yml"} <= set(reviewed)
    assert unprotected == []
