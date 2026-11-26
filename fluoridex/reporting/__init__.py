"""Report generation modules."""

from .json_report import generate_json_report
from .html_report import generate_html_report

__all__ = ["generate_json_report", "generate_html_report"]
