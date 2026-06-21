"""HTML remediation report generation.

Reuses the Markdown renderer's content and converts it to styled HTML, so
the two formats never drift apart.
"""

from __future__ import annotations

import markdown as markdown_lib

from security_copilot.schema import Report

from .markdown_report import render_markdown

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Remediation Report</title>
<style>
  body {{
    font-family: -apple-system, "Segoe UI", Helvetica, Arial, sans-serif;
    max-width: 920px;
    margin: 2rem auto;
    padding: 0 1rem;
    color: #1a1a1a;
    line-height: 1.55;
  }}
  h1, h2, h3, h4 {{ border-bottom: 1px solid #ddd; padding-bottom: 0.3rem; }}
  table {{ border-collapse: collapse; margin-bottom: 1rem; width: 100%; }}
  th, td {{ border: 1px solid #ccc; padding: 0.4rem 0.8rem; text-align: left; }}
  th {{ background: #f4f4f4; }}
  code {{ background: #f4f4f4; padding: 0.1rem 0.3rem; border-radius: 3px; }}
  details {{ margin: 0.5rem 0; background: #fafafa; padding: 0.5rem 1rem; border-radius: 4px; }}
  hr {{ border: none; border-top: 1px solid #eee; margin: 1.5rem 0; }}
</style>
</head>
<body>
{body}
</body>
</html>
"""


def render_html(report: Report) -> str:
    """Render a :class:`Report` as a standalone styled HTML document."""
    body = markdown_lib.markdown(
        render_markdown(report),
        extensions=["tables", "fenced_code", "sane_lists"],
    )
    return _HTML_TEMPLATE.format(body=body)
