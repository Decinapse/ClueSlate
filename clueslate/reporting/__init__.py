"""Forensic report generation (Markdown + self-contained HTML)."""

from clueslate.reporting.report import (
    generate_report, render_markdown, render_html, ReportResult,
)

__all__ = ["generate_report", "render_markdown", "render_html", "ReportResult"]