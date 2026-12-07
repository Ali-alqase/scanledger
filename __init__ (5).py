from . import csv_report, html_report, json_report, markdown


def render(report, format):
    return {"json": json_report, "markdown": markdown, "csv": csv_report, "html": html_report}[format].render(report)
