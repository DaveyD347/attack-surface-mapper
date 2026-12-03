"""Regenerate docs/sample-* by mapping the demo zone: python scripts/gen_samples.py

Uses the made-up CT history in examples/demo/ and the fake resolver in
examples/demo_dns.py, so nothing outside localhost is queried.
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "examples")]

import demo_dns  # noqa: E402
from surfacemap.engine import ScanOptions, scan  # noqa: E402
from surfacemap.report import export_targets, render_csv, render_json, render_markdown, render_text, to_dict  # noqa: E402
from surfacemap.resolver import Resolver, parse_server  # noqa: E402

CT_FILE = ROOT / "examples" / "demo" / "crtsh-example.com.json"
AS_OF = datetime(2026, 12, 1, tzinfo=UTC)
# The "last month" scan the baseline stands for: before jenkins and the S3 assets host appeared.
BASELINE_EXCLUDES = ["jenkins.example.com", "assets.example.com"]


def main() -> None:
    server = demo_dns.start()
    try:

        def options(**kw):
            res = Resolver([parse_server(server.address)], timeout=2, retries=0)
            return ScanOptions(sources=[], files=[str(CT_FILE)], resolver=res, as_of=AS_OF, **kw)

        baseline = to_dict(scan("example.com", options(exclude=BASELINE_EXCLUDES)))
        result = scan("example.com", options(baseline=baseline, baseline_name="baseline.json"))
    finally:
        server.stop()

    # Fixed timestamps and resolver address so regenerating doesn't churn the files
    result.generated_at = AS_OF
    result.sources = ["file:examples/demo/crtsh-example.com.json"]
    result.resolvers = ["127.0.0.1:5353"]
    docs = ROOT / "docs"
    (docs / "sample-output.txt").write_text(render_text(result), encoding="utf-8")
    (docs / "sample-report.md").write_text(render_markdown(result), encoding="utf-8")
    (docs / "sample-report.json").write_text(render_json(result), encoding="utf-8")
    (docs / "sample-hosts.csv").write_text(render_csv(result), encoding="utf-8")
    (docs / "sample-urls.txt").write_text(export_targets(json.loads(render_json(result))), encoding="utf-8")
    print(f"{len(result.hosts)} hosts, {len(result.findings)} findings -> docs/sample-*")


if __name__ == "__main__":
    main()
