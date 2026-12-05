import re
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/pr-preview.yml"


def test_pr_preview_queue_keeps_multiple_pending_runs():
    workflow = WORKFLOW.read_text(encoding="utf-8")
    concurrency = re.search(r"^concurrency:\n((?:^  .+\n)+)", workflow, re.MULTILINE)

    assert concurrency is not None
    assert "  queue: max" in concurrency[1].splitlines()
