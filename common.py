"""Treat scanner-supplied identifiers as untrusted presentation data."""
import html


def markdown_cell(value):
    value = html.escape(str(value), quote=True).replace("\n", " ").replace("\r", " ")
    for char in "|`[]()*_!#":
        value = value.replace(char, f"&#{ord(char)};")
    return value


def csv_cell(value):
    value = str(value)
    # Spreadsheet applications may interpret formulas after leading whitespace.
    if value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value


def location(finding):
    suffix = f":{finding['line']}" if finding["line"] else ""
    return finding["artifact"] + suffix
