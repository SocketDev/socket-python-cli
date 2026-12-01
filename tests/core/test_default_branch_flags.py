"""Which default-branch and head-scan parameters a full scan is created with."""

import pytest

from tests.core.test_strict_blocking_no_manifest_change import cli_runtime  # noqa: F401


def _scan_params(runtime):
    runtime.full_scan.assert_called_once()
    return runtime.full_scan.call_args.args[1]


def test_detected_default_branch_makes_the_scan_the_head(cli_runtime):  # noqa: F811
    cli_runtime.git_repo.is_default_branch = True

    assert cli_runtime.run() == 0

    params = _scan_params(cli_runtime)
    assert params.make_default_branch is True
    assert params.set_as_pending_head is True


@pytest.mark.parametrize("ci_says_default", [True, False])
def test_no_default_branch_wins_over_detection(cli_runtime, ci_says_default):  # noqa: F811
    cli_runtime.git_repo.is_default_branch = ci_says_default

    assert cli_runtime.run(["--no-default-branch"]) == 0

    params = _scan_params(cli_runtime)
    assert params.make_default_branch is False
    assert params.set_as_pending_head is False
