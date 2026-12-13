# This script was fully created by an LLM. 
# This does not impact the framework or its quality. This is a timesaver.
# see 


from __future__ import annotations

import ctypes
import io
import json
import math
import os
import queue
import re
import sys
import tempfile
import threading
import time
import tkinter as tk
from dataclasses import dataclass
from datetime import datetime
from html.parser import HTMLParser
from http.cookiejar import CookieJar
from pathlib import Path
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from urllib.error import HTTPError
from urllib.parse import quote, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPCookieProcessor, Request, build_opener, urlopen


# =============================================================================
# USER CONFIGURATION
# Change values in this section to tune paths, form fields, defaults, or sizing.
# =============================================================================

REPOSITORY_ROOT = Path(__file__).resolve().parent
LOGBUCH_DIRECTORY = REPOSITORY_ROOT / "Yaps" / "logbuch"
LLM_USAGE_FILE = LOGBUCH_DIRECTORY / "!llm-usage.md"
BLL_DOCUMENT_FILE = REPOSITORY_ROOT / "Yaps" / "bll.md"
REFERENCES_BIB_FILE = REPOSITORY_ROOT / "Yaps" / "references.bib"
README_FILE = REPOSITORY_ROOT / "README.md"

DATE_FORMAT = "%d.%m.%Y"
TIME_FORMAT = "%H:%M"

# PDF title extraction: install once with python -m pip install pypdf
REFERENCE_PDF_MAX_BYTES = 40 * 1024 * 1024
REFERENCE_HTTP_TIMEOUT = 30
WAYBACK_WAIT_SECONDS = 180
WAYBACK_POLL_SECONDS = 5
REFERENCE_USER_AGENT = "BLL-Documentation-Helper/1.0"
# Optional authentication: paste your keys between the quotes below.
# Leave blank to try anonymous requests. Get keys (after signing in) from:
# https://archive.org/account/s3.php
# Alternatively set the environment variables below instead of editing keys.
# Keys are only sent to Wayback, never to the webpage being referenced.
WAYBACK_ACCESS_KEY = ""  # YOUR ACCESS KEY HERE
WAYBACK_SECRET_KEY = ""  # YOUR SECRET KEY HERE
WAYBACK_ACCESS_KEY_ENV = "SAVEPAGENOW_ACCESS_KEY"
WAYBACK_SECRET_KEY_ENV = "SAVEPAGENOW_SECRET_KEY"

# Add, remove, or reorder permanent Logbuch sections here. "Tools/Sources" is
# special: it is rendered as reusable checkboxes plus dynamic one-line inputs.
LOGBUCH_FIELDS = (
    "Objective",
    "Work performed",
    "Result",
    "Decision",
    "Problems",
    "Tools/Sources",
    "Next step",
)
TOOLS_SOURCES_FIELD_NAME = "Tools/Sources"
# Keep old headings readable so earlier Assistance bullets remain reusable.
LEGACY_TOOLS_SOURCES_FIELD_NAMES = ("Assistance",)

DEFAULT_LLM_MODEL = "OpenAI GPT 5.6 Sol"
DEFAULT_THINKING_EFFORT = "Medium"
THINKING_EFFORT_OPTIONS = (
    "None",
    "Light/Low",
    "Medium",
    "High",
    "Extra High",
    "Max",
    "Ultra",
)
LLM_DETAIL_FIELDS = (
    ("Purpose", "Purpose"),
    ("Prompt summary", "Prompt summary"),
    ("Output used", "Output used"),
    ("How it was verified", "How it was verified"),
    ("Affected section or commit", "Affected section or commit"),
    ("Link", "Link"),
)

TEXT_CHARACTERS_PER_PAGE = 38 * 65
IMAGE_PAGE_WEIGHT = 0.5

WINDOW_TITLE = "BLL Documentation Helper"
WINDOW_SIZE = "1050x800"
WINDOW_MIN_WIDTH = 780
WINDOW_MIN_HEIGHT = 600
LARGE_TEXT_HEIGHT = 6
ASSISTANCE_CHECKBOX_COLUMNS = 2

# Windows otherwise may bitmap-scale Tkinter's client area, making it blurry on
# high-DPI monitors. Leave the override as None to use the monitor's real DPI.
ENABLE_HIGH_DPI = True
DPI_SCALE_OVERRIDE: float | None = None  # Examples: 1.0 = 100%, 2.0 = 200%.
SCALE_WINDOW_SIZE_WITH_DPI = True

# =============================================================================
# END USER CONFIGURATION
# =============================================================================


HEADING_RE = re.compile(r"^#{1,6}\s+")
BULLET_RE = re.compile(r"^\s*[-+*]\s+(.+?)\s*$")
MARKDOWN_IMAGE_RE = re.compile(r"!\[[^\]]*]\([^)]*\)")
MARKDOWN_REFERENCE_IMAGE_RE = re.compile(r"!\[[^\]]*]\[[^\]]*]")
HTML_IMAGE_RE = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
CITATION_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_:-]*$")
REFERENCE_ENTRY_RE = re.compile(r"^\s*\[@([A-Za-z0-9][A-Za-z0-9_:-]*)\]")
PANDOC_CITATION_BRACKET_RE = re.compile(
    r"(?<!!)\[((?:[^\[\]]*?[\s;-])?@[A-Za-z0-9][A-Za-z0-9_:-]*[^\[\]]*)\](?!\s*[\(\[])"
)
PANDOC_CITATION_KEY_RE = re.compile(r"(?:(?<=^)|(?<=[\s;-]))@([A-Za-z0-9][A-Za-z0-9_:-]*)")
LEGACY_NUMERIC_CITATION_RE = re.compile(r"(?<!!)\[(\d+(?:\s*,\s*[^\[\]]+)?)\](?!\s*[\(\[])")
BIBTEX_ENTRY_RE = re.compile(r"(?m)^\s*@[A-Za-z]+\s*\{\s*([^,\s]+)\s*,")


def enable_windows_high_dpi() -> None:
    if sys.platform != "win32" or not ENABLE_HIGH_DPI:
        return
    try:
        set_context = ctypes.windll.user32.SetProcessDpiAwarenessContext
        set_context.argtypes = [ctypes.c_void_p]
        set_context.restype = ctypes.c_bool
        if set_context(ctypes.c_void_p(-4)):  # PER_MONITOR_AWARE_V2
            return
    except (AttributeError, OSError):
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)  # Per-monitor aware.
        return
    except (AttributeError, OSError):
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except (AttributeError, OSError):
        pass


def window_dpi(window: tk.Tk) -> float:
    if DPI_SCALE_OVERRIDE is not None:
        if DPI_SCALE_OVERRIDE <= 0:
            raise ValueError("DPI_SCALE_OVERRIDE must be greater than zero.")
        return 96.0 * DPI_SCALE_OVERRIDE
    if sys.platform == "win32":
        try:
            get_dpi = ctypes.windll.user32.GetDpiForWindow
            get_dpi.argtypes = [ctypes.c_void_p]
            get_dpi.restype = ctypes.c_uint
            dpi = int(get_dpi(window.winfo_id()))
            if dpi > 0:
                return float(dpi)
        except (AttributeError, OSError):
            pass
    detected = float(window.winfo_fpixels("1i"))
    return detected if detected > 0 else 96.0


def scale_geometry(geometry: str, scale: float) -> str:
    match = re.fullmatch(r"\s*(\d+)x(\d+)\s*", geometry)
    if not match:
        return geometry
    width, height = (int(value) for value in match.groups())
    return f"{round(width * scale)}x{round(height * scale)}"


def normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def read_utf8(path: Path) -> tuple[str, str]:
    raw = path.read_bytes()
    newline = "\r\n" if b"\r\n" in raw else "\n"
    return normalize_newlines(raw.decode("utf-8-sig")), newline


def atomic_write_utf8(path: Path, text: str, newline: str = "\n") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = normalize_newlines(text)
    output = normalized.replace("\n", newline).encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(output)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()


def append_markdown_block(path: Path, block: str) -> None:
    clean_block = normalize_newlines(block).strip("\n")
    if path.exists():
        existing, newline = read_utf8(path)
        combined = existing.rstrip("\n")
        if combined:
            combined += "\n\n---\n\n"
        combined += clean_block + "\n"
    else:
        newline = "\n"
        combined = clean_block + "\n"
    atomic_write_utf8(path, combined, newline)


def trim_outer_blank_lines(text: str) -> str:
    lines = normalize_newlines(text).split("\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


def parse_date(value: str) -> datetime:
    stripped = value.strip()
    parsed = datetime.strptime(stripped, DATE_FORMAT)
    if parsed.strftime(DATE_FORMAT) != stripped:
        raise ValueError(f"Date must use the format {datetime.now().strftime(DATE_FORMAT)}.")
    return parsed


def parse_time(value: str) -> datetime:
    stripped = value.strip()
    parsed = datetime.strptime(stripped, TIME_FORMAT)
    if parsed.strftime(TIME_FORMAT) != stripped:
        raise ValueError("Time must use the format HH:MM.")
    return parsed


def now_date_text() -> str:
    return datetime.now().strftime(DATE_FORMAT)


def now_time_text() -> str:
    return datetime.now().strftime(TIME_FORMAT)


def reference_key(value: str) -> str:
    cleaned = value.strip()
    if cleaned.startswith("@"):
        cleaned = cleaned[1:].strip()
    if not CITATION_KEY_RE.fullmatch(cleaned):
        raise ValueError(
            "Citation key must start with a letter or digit and contain only "
            "letters, digits, '_', '-', or ':' (for example, rust_slices or xiao2026)."
        )
    return cleaned


def reference_url(value: str) -> str:
    value = value.strip()
    if not value or any(character.isspace() or ord(character) < 32 for character in value):
        raise ValueError("Enter a complete http:// or https:// URL without spaces.")
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("Enter a complete http:// or https:// URL.")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Use a public URL without embedded login credentials.")
    # Validate the port and support international hostnames and Unicode paths.
    port = parts.port
    host = parts.hostname.encode("idna").decode("ascii")
    if ":" in host:
        host = f"[{host}]"
    if port is not None:
        host += f":{port}"
    return urlunsplit((
        parts.scheme, host, quote(parts.path, safe="/%:@!$&'()*+,;=-._~"),
        quote(parts.query, safe="%/?@:!$&'()*+,;=-._~"),
        quote(parts.fragment, safe="%/?@:!$&'()*+,;=-._~"),
    ))


def escape_bibtex_text(value: str) -> str:
    replacements = {
        "\\": r"\textbackslash{}",
        "&": r"\&",
        "%": r"\%",
        "$": r"\$",
        "#": r"\#",
        "_": r"\_",
        "{": r"\{",
        "}": r"\}",
    }
    return "".join(replacements.get(ch, ch) for ch in value)


def build_reference(
    key: str,
    title: str,
    url: str,
    date: str,
    archive: str = "",
    accessed_time: str | None = None,
) -> str:
    key = reference_key(key)
    title = title.strip()
    if not title or "\n" in title or "\r" in title:
        raise ValueError("Enter a webpage title on one line.")
    url = reference_url(url)
    date = parse_date(date).strftime(DATE_FORMAT)
    accessed_time = parse_time(
        accessed_time if accessed_time is not None else rounded_half_hour_text()
    ).strftime(TIME_FORMAT)
    archive_text = archive.strip()
    if archive_text:
        archive_url = reference_url(archive_text)
        return (
            f'[@{key}] "{title}" - {url} Accessed on {date} / ~{accessed_time}; '
            f"Archived at: {archive_url}"
        )
    return f'[@{key}] "{title}" - {url} Accessed on {date} / ~{accessed_time}'


def build_bibtex_entry(
    key: str,
    title: str,
    url: str,
    date: str,
    archive: str = "",
    accessed_time: str | None = None,
) -> str:
    key = reference_key(key)
    title = title.strip()
    if not title or "\n" in title or "\r" in title:
        raise ValueError("Enter a webpage title on one line.")
    url = reference_url(url)
    parsed_date = parse_date(date)
    date_text = parsed_date.strftime(DATE_FORMAT)
    iso_date = parsed_date.strftime("%Y-%m-%d")
    accessed_time = parse_time(
        accessed_time if accessed_time is not None else rounded_half_hour_text()
    ).strftime(TIME_FORMAT)
    note_parts = [f"Accessed on {date_text} / ~{accessed_time}"]
    archive_text = archive.strip()
    if archive_text:
        note_parts.append(f"Archived at: {reference_url(archive_text)}")
    lines = [
        f"@online{{{key},",
        f"  title        = {{{{{escape_bibtex_text(title)}}}}},",
        f"  url          = {{{url}}},",
        f"  urldate      = {{{iso_date}}},",
        f"  note         = {{{'; '.join(note_parts)}}},",
        "}",
    ]
    return "\n".join(lines)


def reference_section(text: str) -> tuple[list[str], int, int]:
    """Find a plain or Markdown References: heading outside fenced code."""
    lines = normalize_newlines(text).split("\n")
    headings: list[int] = []
    starts: list[int] = []
    fence = ""
    for index, line in enumerate(lines):
        stripped = line.strip()
        marker = re.match(r"^(`{3,}|~{3,})", stripped)
        if fence:
            if re.fullmatch(re.escape(fence[0]) + "{" + str(len(fence)) + r",}\s*", stripped):
                fence = ""
            continue
        if marker:
            fence = marker.group(1)
            continue
        if HEADING_RE.match(stripped):
            headings.append(index)
        if re.fullmatch(r"(?:#{1,6}\s+)?References:\s*(?:#+)?", stripped, re.IGNORECASE):
            starts.append(index)
    if len(starts) != 1:
        raise ValueError(
            f"Expected one References: heading in {BLL_DOCUMENT_FILE.name}; "
            f"found {len(starts)}. Add it or remove the ambiguity before saving."
        )
    start = starts[0] + 1
    end = next((index for index in headings if index >= start), len(lines))
    return lines, start, end


class DuplicateReferenceError(ValueError):
    pass


def extract_reference_keys(text: str) -> list[str]:
    lines, start, end = reference_section(text)
    keys: list[str] = []
    for line in lines[start:end]:
        match = REFERENCE_ENTRY_RE.match(line)
        if match:
            keys.append(match.group(1))
    return keys


def check_reference_key(text: str, key: str) -> tuple[list[str], int, int]:
    key = reference_key(key)
    lines, start, end = reference_section(text)
    for line in lines[start:end]:
        match = REFERENCE_ENTRY_RE.match(line)
        if match and match.group(1).casefold() == key.casefold():
            raise DuplicateReferenceError(
                f"Reference [@{key}] already exists. Choose another citation key."
            )
    return lines, start, end


def insert_reference(text: str, key: str, entry: str) -> str:
    lines, start, end = check_reference_key(text, key)
    # Use the first available blank line, as in the paper's existing layout.
    empty = next((index for index in range(start, end) if not lines[index].strip()), None)
    if empty is not None:
        lines[empty] = entry
    else:
        lines.insert(end, entry)
    result = "\n".join(lines)
    return result if result.endswith("\n") else result + "\n"


def extract_bibtex_keys(bib_text: str) -> list[str]:
    return [match.group(1) for match in BIBTEX_ENTRY_RE.finditer(normalize_newlines(bib_text))]


def check_bibtex_key(bib_text: str, key: str) -> None:
    key = reference_key(key)
    for existing in extract_bibtex_keys(bib_text):
        if existing.casefold() == key.casefold():
            raise DuplicateReferenceError(
                f"BibLaTeX entry @{key} already exists in {REFERENCES_BIB_FILE.name}."
            )


def insert_bibtex_entry(bib_text: str, key: str, entry: str) -> str:
    check_bibtex_key(bib_text, key)
    cleaned = normalize_newlines(bib_text).rstrip("\n")
    entry_clean = normalize_newlines(entry).strip("\n")
    if cleaned:
        return cleaned + "\n\n" + entry_clean + "\n"
    return entry_clean + "\n"


def strip_fenced_code_blocks(text: str) -> str:
    lines = normalize_newlines(text).split("\n")
    kept: list[str] = []
    fence = ""
    for line in lines:
        stripped = line.strip()
        marker = re.match(r"^(`{3,}|~{3,})", stripped)
        if fence:
            if re.fullmatch(re.escape(fence[0]) + "{" + str(len(fence)) + r",}\s*", stripped):
                fence = ""
            continue
        if marker:
            fence = marker.group(1)
            continue
        kept.append(line)
    return "\n".join(kept)


def body_without_references(text: str) -> str:
    try:
        lines, start, end = reference_section(text)
    except ValueError:
        return normalize_newlines(text)
    # Also omit the References: heading line itself (start - 1).
    body_lines = lines[: max(0, start - 1)] + lines[end:]
    return "\n".join(body_lines)


def extract_inline_citations(text: str) -> list[str]:
    body = strip_fenced_code_blocks(body_without_references(text))
    keys: list[str] = []
    for match in PANDOC_CITATION_BRACKET_RE.finditer(body):
        keys.extend(PANDOC_CITATION_KEY_RE.findall(match.group(1)))
    return keys


def find_legacy_numeric_citations(text: str) -> list[str]:
    body = strip_fenced_code_blocks(body_without_references(text))
    return [match.group(0) for match in LEGACY_NUMERIC_CITATION_RE.finditer(body)]


@dataclass(frozen=True)
class CitationReport:
    inline_occurrences: int
    cited_keys: tuple[str, ...]
    defined_keys: tuple[str, ...]
    missing_references: tuple[str, ...]
    unused_references: tuple[str, ...]
    legacy_numeric_citations: tuple[str, ...]
    bib_missing_keys: tuple[str, ...] = ()
    bib_extra_keys: tuple[str, ...] = ()

    @property
    def is_clean(self) -> bool:
        return not (
            self.missing_references
            or self.unused_references
            or self.legacy_numeric_citations
            or self.bib_missing_keys
            or self.bib_extra_keys
        )


def analyze_citations(text: str, bib_text: str | None = None) -> CitationReport:
    inline_all = extract_inline_citations(text)
    cited_unique = list(dict.fromkeys(inline_all))
    try:
        defined = extract_reference_keys(text)
    except ValueError:
        defined = []
    defined_lookup = {key.casefold() for key in defined}
    cited_lookup = {key.casefold() for key in cited_unique}
    missing = [key for key in cited_unique if key.casefold() not in defined_lookup]
    unused = [key for key in defined if key.casefold() not in cited_lookup]
    legacy = find_legacy_numeric_citations(text)
    bib_missing: list[str] = []
    bib_extra: list[str] = []
    if bib_text is not None:
        bib_keys = extract_bibtex_keys(bib_text)
        bib_lookup = {key.casefold() for key in bib_keys}
        expected_keys = list(dict.fromkeys([*defined, *cited_unique]))
        expected_lookup = {key.casefold() for key in expected_keys}
        bib_missing = [key for key in expected_keys if key.casefold() not in bib_lookup]
        bib_extra = [key for key in bib_keys if key.casefold() not in expected_lookup]
    return CitationReport(
        inline_occurrences=len(inline_all),
        cited_keys=tuple(cited_unique),
        defined_keys=tuple(defined),
        missing_references=tuple(missing),
        unused_references=tuple(unused),
        legacy_numeric_citations=tuple(legacy),
        bib_missing_keys=tuple(bib_missing),
        bib_extra_keys=tuple(bib_extra),
    )


class PageTitleParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.in_title = False
        self.parts: list[str] = []
        self.fallback = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "title":
            self.in_title = True
        if tag == "meta":
            attributes = dict(attrs)
            kind = (attributes.get("property") or attributes.get("name") or "").lower()
            if kind in ("og:title", "twitter:title") and not self.fallback:
                self.fallback = attributes.get("content") or ""

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.parts.append(data)


def extract_pdf_title(raw: bytes) -> str:
    """Prefer metadata; otherwise suggest the first page's largest text heading."""
    try:
        from pypdf import PdfReader
    except ImportError as error:
        raise ValueError("PDF titles need pypdf. Run: python -m pip install pypdf") from error

    def usable(value: object) -> str:
        title = " ".join(value.split()) if isinstance(value, str) else ""
        if title.casefold() in ("", "untitled", "document", "microsoft word", "untitled document"):
            return ""
        return title

    try:
        reader = PdfReader(io.BytesIO(raw))
        if reader.is_encrypted and not reader.decrypt(""):
            raise ValueError("This PDF requires a password; enter its title manually.")
        metadata = reader.metadata
        title = usable(metadata.title if metadata else None)
        if title:
            return title
        # Broken XMP must not prevent the first-page fallback.
        try:
            xmp = reader.xmp_metadata
            titles = (xmp.dc_title or {}) if xmp else {}
            for value in [titles.get("x-default"), *titles.values()]:
                title = usable(value)
                if title:
                    return title
        except Exception:
            pass
        if reader.pages:
            fragments: list[tuple[float, str]] = []

            def collect(text, _cm, _tm, _font, size):
                cleaned = " ".join(text.split())
                if cleaned and any(character.isalpha() for character in cleaned):
                    fragments.append((float(size), cleaned))

            reader.pages[0].extract_text(visitor_text=collect)
            if fragments:
                # A heuristic, not a guaranteed paper title: the editable preview
                # explicitly asks the user to review PDF titles before saving.
                largest = max(size for size, _ in fragments)
                parts = []
                for size, text in fragments:
                    if size >= largest * 0.95:
                        parts.append(text)
                    elif parts:
                        break
                    if len(parts) >= 4:
                        break
                title = usable(" ".join(parts))
                if title:
                    return title
        raise ValueError("No PDF title or selectable first-page text found; enter the title manually (scans need OCR).")
    except ValueError:
        raise
    except Exception as error:
        raise ValueError("Could not read this PDF's title; enter it manually. " + str(error)) from error


def fetch_page_title(url: str) -> str:
    request = Request(reference_url(url), headers={
        "User-Agent": REFERENCE_USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/pdf",
    })
    with urlopen(request, timeout=REFERENCE_HTTP_TIMEOUT) as response:
        content_type = response.headers.get_content_type()
        prefix = response.read(1024)
        # Detect PDF bytes even for download endpoints without a .pdf suffix
        # or with application/octet-stream headers. HTML landing pages stay HTML.
        is_pdf = content_type == "application/pdf" or b"%PDF-" in prefix
        if is_pdf:
            raw = prefix + response.read(REFERENCE_PDF_MAX_BYTES + 1 - len(prefix))
            if len(raw) > REFERENCE_PDF_MAX_BYTES:
                raise ValueError("PDF exceeds the configured download limit; enter its title manually.")
            return extract_pdf_title(raw)
        if content_type not in ("text/html", "application/xhtml+xml"):
            raise ValueError("This source is neither HTML nor PDF; enter its title manually.")
        raw = prefix + response.read(2 * 1024 * 1024 - len(prefix))
        encoding = response.headers.get_content_charset()
        if not encoding:
            meta = re.search(br'<meta\b[^>]*charset\s*=\s*[\"\x27]?\s*([\w-]+)', raw[:8192], re.I)
            encoding = meta.group(1).decode("ascii") if meta else "utf-8"
    try:
        html = raw.decode(encoding, errors="replace")
    except LookupError:
        html = raw.decode("utf-8", errors="replace")
    parser = PageTitleParser()
    parser.feed(html)
    title = " ".join(("".join(parser.parts).strip() or parser.fallback).split())
    if not title:
        raise ValueError("No title found in the page HTML; enter it manually.")
    return title


def wayback_snapshot_url(value: str) -> str:
    candidate = urljoin("https://web.archive.org", value)
    parts = urlsplit(candidate)
    if (parts.scheme in ("http", "https") and parts.hostname == "web.archive.org"
            and re.match(r"^/web/[0-9]{14}(?:[a-z_]+)?/https?://", parts.path)):
        return candidate
    return ""


def archive_page(url: str) -> str:
    """Submit a Save Page Now capture; only return a confirmed snapshot URL.

    SPN2 API: https://docs.google.com/document/d/1Nsv52MvSjbLb2PCpHlat0gkzw0EvtSgpKHu4mk0MnrA/
    """
    url = reference_url(url)
    headers = {"User-Agent": REFERENCE_USER_AGENT, "Accept": "application/json"}
    key = (WAYBACK_ACCESS_KEY or os.environ.get(WAYBACK_ACCESS_KEY_ENV, "")).strip()
    secret = (WAYBACK_SECRET_KEY or os.environ.get(WAYBACK_SECRET_KEY_ENV, "")).strip()
    if bool(key) != bool(secret):
        raise ValueError("Fill in both WAYBACK_ACCESS_KEY and WAYBACK_SECRET_KEY at the top of the script, or neither.")
    if key and secret:
        headers["Authorization"] = f"LOW {key}:{secret}"
    opener = build_opener(HTTPCookieProcessor(CookieJar()))

    def request_result(endpoint: str, data: bytes | None = None) -> dict:
        try:
            with opener.open(Request(endpoint, data=data, headers=headers),
                             timeout=REFERENCE_HTTP_TIMEOUT) as response:
                for location in (response.headers.get("Content-Location", ""), response.geturl()):
                    snapshot = wayback_snapshot_url(location)
                    if snapshot:
                        return {"snapshot": snapshot}
                raw = response.read(2 * 1024 * 1024)
        except HTTPError as error:
            if error.code in (401, 403):
                raise ValueError(
                    "Wayback denied the request. Fill in WAYBACK_ACCESS_KEY and "
                    "WAYBACK_SECRET_KEY at the top (archive.org/account/s3.php), or archive "
                    "in your browser and paste the snapshot link."
                ) from error
            if error.code == 429:
                raise ValueError("Wayback rate limit reached. Wait a few minutes, then retry.") from error
            raise
        try:
            result = json.loads(raw)
        except (ValueError, UnicodeError) as error:
            raise ValueError("Wayback did not return an API result. Try later or paste a snapshot link.") from error
        if not isinstance(result, dict):
            raise ValueError("Wayback returned an unexpected API result.")
        return result

    result = request_result("https://web.archive.org/save", urlencode({"url": url}).encode("utf-8"))
    job_id = result.get("job_id")
    deadline = time.monotonic() + WAYBACK_WAIT_SECONDS
    while True:
        if result.get("snapshot"):
            return result["snapshot"]
        if result.get("status") == "success":
            timestamp = str(result.get("timestamp", ""))
            original = reference_url(result.get("original_url") or url)
            snapshot = wayback_snapshot_url(f"/web/{timestamp}/{original}")
            if snapshot:
                return snapshot
            raise ValueError("Wayback reported success without a valid snapshot location.")
        if result.get("status") == "error" or result.get("error"):
            raise ValueError(str(result.get("message") or result.get("status_ext")
                                 or result.get("error") or "Wayback capture failed."))
        if not job_id:
            raise ValueError("Wayback did not confirm a capture or return a capture job. Try later.")
        if time.monotonic() >= deadline:
            raise TimeoutError("Wayback is still processing. Check in your browser and paste the finished snapshot link.")
        time.sleep(WAYBACK_POLL_SECONDS)
        result = request_result("https://web.archive.org/save/status/" + quote(str(job_id), safe=""))


def rounded_half_hour_text(moment: datetime | None = None) -> str:
    current = moment or datetime.now()
    rounded = current.replace(minute=30 if current.minute >= 30 else 0, second=0, microsecond=0)
    return rounded.strftime(TIME_FORMAT)


def clean_heading_name(value: str) -> str:
    name = value.strip().strip("#").strip().rstrip(":").strip()
    if "\n" in name or "\r" in name:
        raise ValueError("A custom heading must fit on one line.")
    return name


def build_logbook_block(
    date_text: str,
    start_time: str,
    end_time: str,
    content_blocks: list[tuple[str, str]],
) -> str:
    lines = [f"## {date_text} - {start_time} - {end_time}"]
    for heading, body in content_blocks:
        cleaned = trim_outer_blank_lines(body)
        if not cleaned:
            continue
        lines.extend(("", f"#### {heading}:", cleaned))
    return "\n".join(lines)


def build_llm_block(
    date_text: str,
    time_text: str,
    model: str,
    effort: str,
    details: list[tuple[str, str]],
) -> str:
    lines = [
        f"### {date_text}",
        "",
        f"Date: {date_text} / ~{time_text}",
        "",
        f"Tool/model: {model.strip()} on {effort} Thinking Effort.",
    ]
    for label, value in details:
        cleaned = trim_outer_blank_lines(value)
        if not cleaned:
            continue
        value_lines = cleaned.splitlines()
        lines.extend(("", f"{label}: {value_lines[0]}"))
        lines.extend(value_lines[1:])
    return "\n".join(lines)


def iter_dated_log_files(directory: Path) -> list[Path]:
    if not directory.exists():
        return []
    dated: list[tuple[datetime, Path]] = []
    for path in directory.glob("*.md"):
        if path.name.startswith("!"):
            continue
        try:
            date_value = datetime.strptime(path.stem, DATE_FORMAT)
        except ValueError:
            continue
        dated.append((date_value, path))
    return [path for _, path in sorted(dated, key=lambda item: (item[0], item[1].name))]


def collect_assistance_items(directory: Path) -> list[str]:
    found: dict[str, str] = {}
    accepted_headings = {
        f"#### {heading}:".casefold()
        for heading in (
            TOOLS_SOURCES_FIELD_NAME,
            *LEGACY_TOOLS_SOURCES_FIELD_NAMES,
        )
    }
    for path in iter_dated_log_files(directory):
        text, _ = read_utf8(path)
        in_assistance = False
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.casefold() in accepted_headings:
                in_assistance = True
                continue
            if in_assistance and HEADING_RE.match(stripped):
                in_assistance = False
            if not in_assistance:
                continue
            match = BULLET_RE.match(line)
            if not match:
                continue
            item = match.group(1).strip()
            if item:
                found.setdefault(item.casefold(), item)
    return sorted(found.values(), key=str.casefold)


def parse_log_heading(line: str) -> tuple[datetime, datetime] | None:
    if not line.startswith("## "):
        return None
    parts = [part.strip() for part in line[3:].split(" - ", 2)]
    if len(parts) != 3:
        return None
    try:
        parse_date(parts[0])
        return parse_time(parts[1]), parse_time(parts[2])
    except ValueError:
        return None


def calculate_work_minutes(directory: Path) -> tuple[int, int]:
    total_minutes = 0
    ignored_headings = 0
    for path in iter_dated_log_files(directory):
        text, _ = read_utf8(path)
        for line in text.splitlines():
            if not line.startswith("## "):
                continue
            times = parse_log_heading(line)
            if times is None:
                ignored_headings += 1
                continue
            start, end = times
            start_minutes = start.hour * 60 + start.minute
            end_minutes = end.hour * 60 + end.minute
            duration = end_minutes - start_minutes
            if duration < 0:
                duration += 24 * 60
            total_minutes += duration
    return total_minutes, ignored_headings


def markdown_visible_text_and_images(markdown: str) -> tuple[str, int]:
    text = normalize_newlines(markdown)
    image_count = (
        len(MARKDOWN_IMAGE_RE.findall(text))
        + len(MARKDOWN_REFERENCE_IMAGE_RE.findall(text))
        + len(HTML_IMAGE_RE.findall(text))
    )
    text = MARKDOWN_IMAGE_RE.sub(" ", text)
    text = MARKDOWN_REFERENCE_IMAGE_RE.sub(" ", text)
    text = HTML_IMAGE_RE.sub(" ", text)
    text = re.sub(r"<!--.*?-->", " ", text, flags=re.DOTALL)
    text = re.sub(r"(?m)^\s*(?:```|~~~).*$", " ", text)
    text = re.sub(r"(?<!!)\[([^\]]+)]\([^)]*\)", r"\1", text)
    text = PANDOC_CITATION_BRACKET_RE.sub(" ", text)
    text = re.sub(r"(?<!!)\[([^\]]+)]\[[^\]]*]", r"\1", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"(?m)^\s{0,3}(?:#{1,6}\s+|>\s*|[-+*]\s+|\d+[.)]\s+)", "", text)
    text = re.sub(r"[*_~`|]", "", text)
    return re.sub(r"\s+", " ", text).strip(), image_count


@dataclass(frozen=True)
class StatsSnapshot:
    work_minutes: int
    ignored_log_headings: int
    nonempty_lines: int
    visible_characters: int
    image_count: int
    text_page_equivalent: float
    image_page_equivalent: float
    estimated_pages: int
    citations: CitationReport | None = None

    @property
    def hours_label(self) -> str:
        hours, minutes = divmod(self.work_minutes, 60)
        return f"{hours}h {minutes}min"


def calculate_stats(
    logbook_directory: Path = LOGBUCH_DIRECTORY,
    bll_file: Path = BLL_DOCUMENT_FILE,
    bib_file: Path | None = REFERENCES_BIB_FILE,
) -> StatsSnapshot:
    work_minutes, ignored = calculate_work_minutes(logbook_directory)
    markdown, _ = read_utf8(bll_file)
    bib_text = read_utf8(bib_file)[0] if (bib_file is not None and bib_file.exists()) else None
    nonempty_lines = sum(1 for line in markdown.splitlines() if line.strip())
    visible_text, image_count = markdown_visible_text_and_images(markdown)
    text_pages = len(visible_text) / TEXT_CHARACTERS_PER_PAGE
    image_pages = image_count * IMAGE_PAGE_WEIGHT
    combined = text_pages + image_pages
    return StatsSnapshot(
        work_minutes=work_minutes,
        ignored_log_headings=ignored,
        nonempty_lines=nonempty_lines,
        visible_characters=len(visible_text),
        image_count=image_count,
        text_page_equivalent=text_pages,
        image_page_equivalent=image_pages,
        estimated_pages=math.ceil(combined) if combined > 0 else 0,
        citations=analyze_citations(markdown, bib_text),
    )


def replace_single_stat(text: str, label: str, value: str) -> str:
    pattern = re.compile(rf"(?m)^(\s*-\s*{re.escape(label)}:\s*).*$")
    updated, replacements = pattern.subn(lambda match: match.group(1) + value, text)
    if replacements != 1:
        raise ValueError(
            f"Expected exactly one '{label}' line in README.md, found {replacements}."
        )
    return updated


def update_readme_stats(path: Path, stats: StatsSnapshot) -> None:
    text, newline = read_utf8(path)
    text = replace_single_stat(text, "Hours worked", stats.hours_label)
    text = replace_single_stat(text, "Lines yapped in bll.md", str(stats.nonempty_lines))
    text = replace_single_stat(text, "Estimated doc pages", str(stats.estimated_pages))
    atomic_write_utf8(path, text, newline)


class VerticalScrolledFrame(ttk.Frame):
    def __init__(self, parent: tk.Misc) -> None:
        super().__init__(parent)
        self.canvas = tk.Canvas(self, highlightthickness=0)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.content = ttk.Frame(self.canvas)
        self.window_id = self.canvas.create_window(
            (0, 0), window=self.content, anchor="nw"
        )
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.grid(row=0, column=0, sticky="nsew")
        self.scrollbar.grid(row=0, column=1, sticky="ns")
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)
        self.content.bind("<Configure>", self._update_scroll_region)
        self.canvas.bind("<Configure>", self._resize_content)
        self.canvas.bind("<Enter>", self._bind_mousewheel)
        self.canvas.bind("<Leave>", self._unbind_mousewheel)

    def _update_scroll_region(self, _event: tk.Event) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def _resize_content(self, event: tk.Event) -> None:
        self.canvas.itemconfigure(self.window_id, width=event.width)

    def _bind_mousewheel(self, _event: tk.Event) -> None:
        self.canvas.bind_all("<MouseWheel>", self._on_mousewheel)

    def _unbind_mousewheel(self, _event: tk.Event) -> None:
        self.canvas.unbind_all("<MouseWheel>")

    def _on_mousewheel(self, event: tk.Event) -> None:
        self.canvas.yview_scroll(int(-event.delta / 120), "units")


class DocumentationHelper(tk.Tk):
    def __init__(self) -> None:
        enable_windows_high_dpi()
        super().__init__()
        self.current_dpi = window_dpi(self)
        self.tk.call("tk", "scaling", self.current_dpi / 72.0)
        size_scale = (
            self.current_dpi / 96.0 if SCALE_WINDOW_SIZE_WITH_DPI else 1.0
        )
        self.title(WINDOW_TITLE)
        self.geometry(scale_geometry(WINDOW_SIZE, size_scale))
        self.minsize(
            round(WINDOW_MIN_WIDTH * size_scale),
            round(WINDOW_MIN_HEIGHT * size_scale),
        )
        self.bind("<Configure>", self._refresh_monitor_dpi, add="+")

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=8)

        self.logbook_tab = ttk.Frame(self.notebook)
        self.llm_tab = ttk.Frame(self.notebook)
        self.references_tab = ttk.Frame(self.notebook)
        self.stats_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.logbook_tab, text="Logbuch")
        self.notebook.add(self.llm_tab, text="LLM Usage")
        self.notebook.add(self.references_tab, text="References")
        self.notebook.add(self.stats_tab, text="Update Stats")

        self._build_logbook_tab()
        self._build_llm_tab()
        self._build_references_tab()
        self._build_stats_tab()
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

    def _refresh_monitor_dpi(self, event: tk.Event) -> None:
        if event.widget is not self:
            return
        detected_dpi = window_dpi(self)
        if abs(detected_dpi - self.current_dpi) < 1:
            return
        self.current_dpi = detected_dpi
        self.tk.call("tk", "scaling", detected_dpi / 72.0)

    @staticmethod
    def _add_text_area(
        parent: tk.Misc, heading: str, height: int = LARGE_TEXT_HEIGHT
    ) -> ScrolledText:
        frame = ttk.LabelFrame(parent, text=f"{heading}:")
        frame.pack(fill="x", padx=8, pady=5)
        widget = ScrolledText(frame, height=height, wrap="word", undo=True)
        widget.pack(fill="both", expand=True, padx=6, pady=6)
        return widget

    @staticmethod
    def _set_text(widget: tk.Text, value: str) -> None:
        widget.delete("1.0", "end")
        if value:
            widget.insert("1.0", value)

    def _build_logbook_tab(self) -> None:
        self.logbook_tab.rowconfigure(0, weight=1)
        self.logbook_tab.columnconfigure(0, weight=1)
        scroll = VerticalScrolledFrame(self.logbook_tab)
        scroll.grid(row=0, column=0, sticky="nsew")
        body = scroll.content

        metadata = ttk.LabelFrame(body, text="Entry details")
        metadata.pack(fill="x", padx=8, pady=(8, 5))
        self.log_date_var = tk.StringVar(value=now_date_text())
        self.log_start_var = tk.StringVar()
        self.log_end_var = tk.StringVar(value=now_time_text())
        self.log_end_is_automatic = True
        ttk.Label(metadata, text="Date:").grid(row=0, column=0, padx=5, pady=6)
        ttk.Entry(metadata, textvariable=self.log_date_var, width=14).grid(
            row=0, column=1, padx=5, pady=6
        )
        ttk.Button(
            metadata, text="Today", command=lambda: self.log_date_var.set(now_date_text())
        ).grid(row=0, column=2, padx=(0, 12), pady=6)
        ttk.Label(metadata, text="Start time:").grid(row=0, column=3, padx=5, pady=6)
        ttk.Entry(metadata, textvariable=self.log_start_var, width=9).grid(
            row=0, column=4, padx=5, pady=6
        )
        ttk.Label(metadata, text="End time:").grid(row=0, column=5, padx=5, pady=6)
        end_entry = ttk.Entry(metadata, textvariable=self.log_end_var, width=9)
        end_entry.grid(row=0, column=6, padx=5, pady=6)
        end_entry.bind("<KeyRelease>", self._mark_log_end_as_manual)
        ttk.Button(
            metadata, text="Now", command=self._set_log_end_to_now
        ).grid(row=0, column=7, padx=(0, 5), pady=6)

        self.log_section_widgets: dict[str, ScrolledText] = {}
        self.assistance_checkbox_vars: dict[str, tk.BooleanVar] = {}
        self.assistance_new_rows: list[dict[str, object]] = []
        for heading in LOGBUCH_FIELDS:
            if heading == TOOLS_SOURCES_FIELD_NAME:
                self._build_assistance_editor(body)
            else:
                self.log_section_widgets[heading] = self._add_text_area(body, heading)

        custom_header = ttk.Frame(body)
        custom_header.pack(fill="x", padx=8, pady=(10, 3))
        ttk.Label(custom_header, text="Custom sections").pack(side="left")
        ttk.Button(
            custom_header, text="Add custom section", command=self._add_custom_section
        ).pack(side="right")
        self.custom_sections_container = ttk.Frame(body)
        self.custom_sections_container.pack(fill="x")
        self.custom_sections: list[dict[str, object]] = []

        actions = ttk.Frame(self.logbook_tab)
        actions.grid(row=1, column=0, sticky="ew", padx=8, pady=(4, 8))
        self.log_status_var = tk.StringVar(
            value=f"Entries are written to {LOGBUCH_DIRECTORY}"
        )
        ttk.Label(actions, textvariable=self.log_status_var).pack(side="left")
        ttk.Button(actions, text="Save Logbuch Entry", command=self._save_logbook).pack(
            side="right"
        )
        self._refresh_assistance_choices()

    def _build_assistance_editor(self, parent: tk.Misc) -> None:
        frame = ttk.LabelFrame(parent, text=f"{TOOLS_SOURCES_FIELD_NAME}:")
        frame.pack(fill="x", padx=8, pady=5)
        ttk.Label(
            frame,
            text="Previously used items (select any that apply):",
        ).pack(anchor="w", padx=6, pady=(6, 2))
        self.assistance_choices_frame = ttk.Frame(frame)
        self.assistance_choices_frame.pack(fill="x", padx=6)
        ttk.Separator(frame).pack(fill="x", padx=6, pady=6)
        ttk.Label(
            frame,
            text="New items (a new row appears when the last row is filled):",
        ).pack(anchor="w", padx=6, pady=(0, 2))
        self.assistance_new_frame = ttk.Frame(frame)
        self.assistance_new_frame.pack(fill="x", padx=6, pady=(0, 6))
        self._add_assistance_input()

    def _refresh_assistance_choices(self) -> None:
        selected = {
            name.casefold()
            for name, variable in self.assistance_checkbox_vars.items()
            if variable.get()
        }
        for child in self.assistance_choices_frame.winfo_children():
            child.destroy()
        self.assistance_checkbox_vars.clear()
        try:
            items = collect_assistance_items(LOGBUCH_DIRECTORY)
        except OSError as error:
            items = []
            self.log_status_var.set(f"Could not read prior Tools/Sources items: {error}")
        if not items:
            ttk.Label(
                self.assistance_choices_frame,
                text="No prior Tools/Sources bullets found.",
            ).grid(row=0, column=0, sticky="w", pady=3)
            return
        for index, item in enumerate(items):
            variable = tk.BooleanVar(value=item.casefold() in selected)
            self.assistance_checkbox_vars[item] = variable
            ttk.Checkbutton(
                self.assistance_choices_frame, text=item, variable=variable
            ).grid(
                row=index // ASSISTANCE_CHECKBOX_COLUMNS,
                column=index % ASSISTANCE_CHECKBOX_COLUMNS,
                sticky="w",
                padx=(0, 20),
                pady=2,
            )

    def _add_assistance_input(self, initial: str = "") -> None:
        row = ttk.Frame(self.assistance_new_frame)
        row.pack(fill="x", pady=2)
        variable = tk.StringVar(value=initial)
        entry = ttk.Entry(row, textvariable=variable)
        entry.pack(side="left", fill="x", expand=True)
        record: dict[str, object] = {"frame": row, "variable": variable}
        ttk.Button(
            row,
            text="Remove",
            command=lambda current=record: self._remove_assistance_input(current),
        ).pack(side="left", padx=(5, 0))
        self.assistance_new_rows.append(record)
        variable.trace_add("write", lambda *_args: self._ensure_blank_assistance_input())

    def _remove_assistance_input(self, record: dict[str, object]) -> None:
        if record in self.assistance_new_rows:
            self.assistance_new_rows.remove(record)
            frame = record["frame"]
            assert isinstance(frame, ttk.Frame)
            frame.destroy()
        self._ensure_blank_assistance_input()

    def _ensure_blank_assistance_input(self) -> None:
        if not self.assistance_new_rows:
            self._add_assistance_input()
            return
        has_blank = any(
            not str(record["variable"].get()).strip()  # type: ignore[union-attr]
            for record in self.assistance_new_rows
        )
        if not has_blank:
            self._add_assistance_input()

    def _add_custom_section(self) -> None:
        frame = ttk.LabelFrame(
            self.custom_sections_container,
            text=f"Custom section {len(self.custom_sections) + 1}",
        )
        frame.pack(fill="x", padx=8, pady=5)
        header_row = ttk.Frame(frame)
        header_row.pack(fill="x", padx=6, pady=(6, 3))
        ttk.Label(header_row, text="Heading name:").pack(side="left")
        name_variable = tk.StringVar()
        ttk.Entry(header_row, textvariable=name_variable).pack(
            side="left", fill="x", expand=True, padx=6
        )
        record: dict[str, object] = {"frame": frame, "name": name_variable}
        ttk.Button(
            header_row,
            text="Remove",
            command=lambda current=record: self._remove_custom_section(current),
        ).pack(side="right")
        text_widget = ScrolledText(
            frame, height=LARGE_TEXT_HEIGHT, wrap="word", undo=True
        )
        text_widget.pack(fill="both", expand=True, padx=6, pady=(3, 6))
        record["text"] = text_widget
        self.custom_sections.append(record)

    def _remove_custom_section(self, record: dict[str, object]) -> None:
        if record in self.custom_sections:
            self.custom_sections.remove(record)
            frame = record["frame"]
            assert isinstance(frame, ttk.LabelFrame)
            frame.destroy()

    def _selected_assistance_items(self) -> list[str]:
        candidates = [
            item
            for item, variable in self.assistance_checkbox_vars.items()
            if variable.get()
        ]
        candidates.extend(
            str(record["variable"].get()).strip()  # type: ignore[union-attr]
            for record in self.assistance_new_rows
            if str(record["variable"].get()).strip()  # type: ignore[union-attr]
        )
        unique: dict[str, str] = {}
        for item in candidates:
            unique.setdefault(item.casefold(), item)
        return list(unique.values())

    def _mark_log_end_as_manual(self, _event: tk.Event) -> None:
        self.log_end_is_automatic = False

    def _set_log_end_to_now(self) -> None:
        self.log_end_var.set(now_time_text())
        self.log_end_is_automatic = True

    def _save_logbook(self) -> None:
        try:
            if self.log_end_is_automatic:
                self.log_end_var.set(now_time_text())
            parsed_date = parse_date(self.log_date_var.get())
            parse_time(self.log_start_var.get())
            parse_time(self.log_end_var.get())
            date_text = parsed_date.strftime(DATE_FORMAT)
            content_blocks: list[tuple[str, str]] = []
            for heading in LOGBUCH_FIELDS:
                if heading == TOOLS_SOURCES_FIELD_NAME:
                    assistance = self._selected_assistance_items()
                    if assistance:
                        content_blocks.append(
                            (heading, "\n".join(f"- {item}" for item in assistance))
                        )
                    continue
                widget = self.log_section_widgets[heading]
                value = trim_outer_blank_lines(widget.get("1.0", "end-1c"))
                if value:
                    content_blocks.append((heading, value))
            for record in self.custom_sections:
                widget = record["text"]
                assert isinstance(widget, ScrolledText)
                value = trim_outer_blank_lines(widget.get("1.0", "end-1c"))
                if not value:
                    continue
                name_variable = record["name"]
                assert isinstance(name_variable, tk.StringVar)
                name = clean_heading_name(name_variable.get())
                if not name:
                    raise ValueError("A custom section with content needs a heading name.")
                content_blocks.append((name, value))
            if not content_blocks:
                raise ValueError("Enter content in at least one Logbuch section.")
            block = build_logbook_block(
                date_text,
                self.log_start_var.get().strip(),
                self.log_end_var.get().strip(),
                content_blocks,
            )
            destination = LOGBUCH_DIRECTORY / f"{date_text}.md"
            append_markdown_block(destination, block)
        except (OSError, UnicodeError, ValueError) as error:
            messagebox.showerror("Could not save Logbuch entry", str(error), parent=self)
            return
        self.log_status_var.set(f"Saved a complete entry to {destination.name}")
        self._reset_logbook_form()

    def _reset_logbook_form(self) -> None:
        for widget in self.log_section_widgets.values():
            self._set_text(widget, "")
        for variable in self.assistance_checkbox_vars.values():
            variable.set(False)
        for record in list(self.assistance_new_rows):
            frame = record["frame"]
            assert isinstance(frame, ttk.Frame)
            frame.destroy()
        self.assistance_new_rows.clear()
        self._add_assistance_input()
        for record in list(self.custom_sections):
            self._remove_custom_section(record)
        self.log_date_var.set(now_date_text())
        self.log_start_var.set("")
        self._set_log_end_to_now()
        self._refresh_assistance_choices()

    def _build_llm_tab(self) -> None:
        self.llm_tab.rowconfigure(0, weight=1)
        self.llm_tab.columnconfigure(0, weight=1)
        scroll = VerticalScrolledFrame(self.llm_tab)
        scroll.grid(row=0, column=0, sticky="nsew")
        body = scroll.content

        metadata = ttk.LabelFrame(body, text="LLM details")
        metadata.pack(fill="x", padx=8, pady=(8, 5))
        metadata.columnconfigure(1, weight=1)
        self.llm_date_var = tk.StringVar(value=now_date_text())
        self.llm_time_var = tk.StringVar(value=rounded_half_hour_text())
        self.llm_model_var = tk.StringVar(value=DEFAULT_LLM_MODEL)
        self.llm_effort_var = tk.StringVar(value=DEFAULT_THINKING_EFFORT)
        self.llm_time_is_automatic = True

        ttk.Label(metadata, text="Date:").grid(
            row=0, column=0, sticky="w", padx=6, pady=5
        )
        date_row = ttk.Frame(metadata)
        date_row.grid(row=0, column=1, sticky="ew", padx=6, pady=5)
        ttk.Entry(date_row, textvariable=self.llm_date_var, width=14).pack(side="left")
        ttk.Button(
            date_row, text="Today", command=lambda: self.llm_date_var.set(now_date_text())
        ).pack(side="left", padx=5)

        ttk.Label(metadata, text="Rounded time:").grid(
            row=0, column=2, sticky="w", padx=6, pady=5
        )
        time_row = ttk.Frame(metadata)
        time_row.grid(row=0, column=3, sticky="w", padx=6, pady=5)
        time_entry = ttk.Entry(time_row, textvariable=self.llm_time_var, width=9)
        time_entry.pack(side="left")
        time_entry.bind("<KeyRelease>", self._mark_llm_time_as_manual)
        ttk.Button(
            time_row,
            text="Round current",
            command=self._set_llm_time_to_current,
        ).pack(side="left", padx=5)

        ttk.Label(metadata, text="Tool/model:").grid(
            row=1, column=0, sticky="w", padx=6, pady=5
        )
        ttk.Entry(metadata, textvariable=self.llm_model_var).grid(
            row=1, column=1, sticky="ew", padx=6, pady=5
        )
        ttk.Label(metadata, text="on").grid(row=1, column=2, padx=6, pady=5)
        ttk.Combobox(
            metadata,
            textvariable=self.llm_effort_var,
            values=THINKING_EFFORT_OPTIONS,
            state="readonly",
            width=15,
        ).grid(row=1, column=3, sticky="w", padx=6, pady=5)
        ttk.Label(metadata, text="Thinking Effort.").grid(
            row=1, column=4, sticky="w", padx=6, pady=5
        )

        self.llm_detail_widgets: dict[str, ScrolledText] = {}
        for key, label in LLM_DETAIL_FIELDS:
            height = 3 if key == "Link" else LARGE_TEXT_HEIGHT
            self.llm_detail_widgets[key] = self._add_text_area(body, label, height)

        actions = ttk.Frame(self.llm_tab)
        actions.grid(row=1, column=0, sticky="ew", padx=8, pady=(4, 8))
        self.llm_status_var = tk.StringVar(value=f"Records are appended to {LLM_USAGE_FILE}")
        ttk.Label(actions, textvariable=self.llm_status_var).pack(side="left")
        ttk.Button(actions, text="Save LLM Record", command=self._save_llm_record).pack(
            side="right"
        )

    def _mark_llm_time_as_manual(self, _event: tk.Event) -> None:
        self.llm_time_is_automatic = False

    def _set_llm_time_to_current(self) -> None:
        self.llm_time_var.set(rounded_half_hour_text())
        self.llm_time_is_automatic = True

    def _save_llm_record(self) -> None:
        try:
            if self.llm_time_is_automatic:
                self.llm_time_var.set(rounded_half_hour_text())
            parsed_date = parse_date(self.llm_date_var.get())
            parse_time(self.llm_time_var.get())
            model = self.llm_model_var.get().strip()
            effort = self.llm_effort_var.get()
            if not model:
                raise ValueError("Tool/model cannot be empty.")
            if effort not in THINKING_EFFORT_OPTIONS:
                raise ValueError("Select a configured Thinking Effort.")
            details: list[tuple[str, str]] = []
            for key, label in LLM_DETAIL_FIELDS:
                value = trim_outer_blank_lines(
                    self.llm_detail_widgets[key].get("1.0", "end-1c")
                )
                if value:
                    details.append((label, value))
            if not details:
                raise ValueError("Enter content in at least one LLM documentation field.")
            block = build_llm_block(
                parsed_date.strftime(DATE_FORMAT),
                self.llm_time_var.get().strip(),
                model,
                effort,
                details,
            )
            append_markdown_block(LLM_USAGE_FILE, block)
        except (OSError, UnicodeError, ValueError) as error:
            messagebox.showerror("Could not save LLM record", str(error), parent=self)
            return
        self.llm_status_var.set("Saved a new LLM usage record.")
        for widget in self.llm_detail_widgets.values():
            self._set_text(widget, "")
        self.llm_date_var.set(now_date_text())
        self._set_llm_time_to_current()

    def _build_references_tab(self) -> None:
        self.references_tab.columnconfigure(0, weight=1)
        fields = ttk.LabelFrame(self.references_tab, text="Reference details (all fields are editable)")
        fields.grid(row=0, column=0, sticky="ew", padx=12, pady=12)
        fields.columnconfigure(1, weight=1)
        self.reference_vars = {
            "key": tk.StringVar(), "url": tk.StringVar(),
            "title": tk.StringVar(), "date": tk.StringVar(value=now_date_text()),
            "archive": tk.StringVar(),
            "accessed_time": tk.StringVar(value=rounded_half_hour_text()),
        }
        self.reference_revisions = {key: 0 for key in self.reference_vars}
        self.reference_busy = False
        self.reference_time_is_automatic = True
        labels = (("key", "Citation key (e.g. rust_slices):"), ("url", "Source URL:"),
                  ("title", "Source title:"), ("date", "Accessed on (DD.MM.YYYY):"),
                  ("accessed_time", "Access time (~HH:MM):"), ("archive", "Archived at (optional):"))
        for row, (key, label) in enumerate(labels):
            ttk.Label(fields, text=label).grid(row=row, column=0, sticky="w", padx=8, pady=7)
            ttk.Entry(fields, textvariable=self.reference_vars[key]).grid(
                row=row, column=1, sticky="ew", padx=8, pady=7
            )
        ttk.Button(fields, text="Today", command=lambda: self.reference_vars["date"].set(now_date_text())).grid(
            row=3, column=2, padx=(0, 8)
        )
        ttk.Button(fields, text="Round current", command=self._set_reference_time_to_current).grid(
            row=4, column=2, padx=(0, 8)
        )
        ttk.Label(
            self.references_tab,
            text="Enter a semantic citation key (without @, e.g. xiao2026 or rust_slices) and URL, "
                 "fetch the details, then review and save. Fetching sends the URL to Wayback for public archiving. "
                 "PDF titles use metadata or a first-page guess: review before saving. "
                 "Archive URL is optional (e.g. for videos). Saving updates both bll.md and references.bib.",
            wraplength=700, justify="left",
        ).grid(row=1, column=0, sticky="w", padx=16, pady=(0, 10))
        actions = ttk.Frame(self.references_tab)
        actions.grid(row=2, column=0, sticky="ew", padx=12)
        self.reference_fetch_buttons = []
        for label, action in (("Fetch title + archive", "both"),
                              ("Fetch title only", "title"), ("Archive only", "archive")):
            button = ttk.Button(actions, text=label, command=lambda mode=action: self._fetch_reference(mode))
            button.pack(side="left", padx=(0, 6))
            self.reference_fetch_buttons.append(button)
        preview = ttk.LabelFrame(self.references_tab, text="Reference preview")
        preview.grid(row=3, column=0, sticky="ew", padx=12, pady=12)
        self.reference_preview = ScrolledText(preview, height=5, wrap="word", state="disabled")
        self.reference_preview.pack(fill="x", padx=8, pady=8)
        self.reference_status_var = tk.StringVar(
            value=f"References are saved to {BLL_DOCUMENT_FILE.name} and {REFERENCES_BIB_FILE.name}"
        )
        ttk.Label(self.references_tab, textvariable=self.reference_status_var,
                  wraplength=700, justify="left").grid(row=4, column=0, sticky="w", padx=16, pady=6)
        self.reference_save_button = ttk.Button(
            self.references_tab, text="Save Reference", command=self._save_reference
        )
        self.reference_save_button.grid(row=5, column=0, sticky="e", padx=12, pady=8)
        for key, variable in self.reference_vars.items():
            variable.trace_add("write", lambda *_args, field=key: self._reference_field_changed(field))
        self._update_reference_preview()

    def _set_reference_time_to_current(self) -> None:
        self.reference_vars["accessed_time"].set(rounded_half_hour_text())
        self.reference_time_is_automatic = True

    def _reference_field_changed(self, key: str) -> None:
        if key == "accessed_time":
            self.reference_time_is_automatic = False
        self.reference_revisions[key] += 1
        if key == "url":
            # Do not keep another webpage's title or snapshot when the URL changes.
            self.reference_vars["title"].set("")
            self.reference_vars["archive"].set("")
        self._update_reference_preview()

    def _update_reference_preview(self) -> None:
        values = {key: variable.get().strip() for key, variable in self.reference_vars.items()}
        key_preview = values["key"].lstrip("@").strip() or "citation_key"
        archive_suffix = f'; Archived at: {values["archive"]}' if values["archive"] else ""
        text = (
            f'[@{key_preview}] "{values["title"] or "Webpage title"}" - '
            f'{values["url"] or "URL"} Accessed on {values["date"]} / ~{values["accessed_time"]}'
            f"{archive_suffix}\n"
            f"Inline citation: [@{key_preview}]  |  With page: [@{key_preview}, p. 2]"
        )
        self.reference_preview.configure(state="normal")
        self._set_text(self.reference_preview, text)
        self.reference_preview.configure(state="disabled")

    def _set_reference_busy(self, busy: bool) -> None:
        self.reference_busy = busy
        state = "disabled" if busy else "normal"
        for button in self.reference_fetch_buttons:
            button.configure(state=state)
        self.reference_save_button.configure(state=state)

    def _fetch_reference(self, mode: str) -> None:
        if self.reference_busy:
            return
        try:
            url = reference_url(self.reference_vars["url"].get())
            key = reference_key(self.reference_vars["key"].get())
            # Catch a missing heading or duplicate before asking Wayback to capture.
            text, _ = read_utf8(BLL_DOCUMENT_FILE)
            check_reference_key(text, key)
            if REFERENCES_BIB_FILE.exists():
                bib_text, _ = read_utf8(REFERENCES_BIB_FILE)
                check_bibtex_key(bib_text, key)
        except DuplicateReferenceError as error:
            messagebox.showwarning("Duplicate reference", str(error), parent=self)
            return
        except (OSError, UnicodeError, ValueError) as error:
            messagebox.showerror("Could not fetch reference", str(error), parent=self)
            return
        if self.reference_time_is_automatic:
            self._set_reference_time_to_current()
        revisions = self.reference_revisions.copy()
        events: queue.Queue[tuple[str, str]] = queue.Queue()
        self._set_reference_busy(True)
        self.reference_status_var.set("Fetching title..." if mode != "archive" else "Requesting Wayback capture...")

        def worker() -> None:
            # Workers never touch Tk: the main thread polls the queue with after().
            try:
                if mode in ("both", "title"):
                    try:
                        events.put(("title", fetch_page_title(url)))
                    except Exception as error:
                        events.put(("error", f"Title: {error}"))
                if mode in ("both", "archive"):
                    events.put(("status", "Waiting for Wayback capture (up to about 3 minutes)..."))
                    try:
                        events.put(("archive", archive_page(url)))
                    except Exception as error:
                        events.put(("error", f"Archive: {error}"))
            finally:
                events.put(("done", ""))

        threading.Thread(target=worker, daemon=True).start()
        self.after(100, self._poll_reference_fetch, events, revisions, [])

    def _poll_reference_fetch(self, events: queue.Queue, revisions: dict[str, int], errors: list[str]) -> None:
        while True:
            try:
                key, value = events.get_nowait()
            except queue.Empty:
                break
            same_url = self.reference_revisions["url"] == revisions["url"]
            if key == "done":
                self._set_reference_busy(False)
                if not same_url:
                    self.reference_status_var.set("URL changed; old results were discarded. Fetch details for the new URL.")
                elif errors:
                    self.reference_status_var.set("\n".join(errors) + "\nYou can edit the fields or retry.")
                else:
                    self.reference_status_var.set("Fetch finished. Review the fields, then save. Any edits you made were kept.")
                return
            if key == "error":
                errors.append(value)
            elif key == "status" and same_url:
                self.reference_status_var.set(value)
            elif key in ("title", "archive") and same_url and self.reference_revisions[key] == revisions[key]:
                self.reference_vars[key].set(value)
        self.after(100, self._poll_reference_fetch, events, revisions, errors)

    def _save_reference(self) -> None:
        if self.reference_busy:
            return
        try:
            if self.reference_time_is_automatic:
                self._set_reference_time_to_current()
            values = {key: variable.get() for key, variable in self.reference_vars.items()}
            normalized_key = reference_key(values["key"])
            entry = build_reference(**values)
            bib_entry = build_bibtex_entry(**values)
            # Re-read immediately before saving, including duplicate checks in both files.
            text, newline = read_utf8(BLL_DOCUMENT_FILE)
            updated = insert_reference(text, normalized_key, entry)
            if REFERENCES_BIB_FILE.exists():
                bib_text, bib_newline = read_utf8(REFERENCES_BIB_FILE)
            else:
                bib_text, bib_newline = "", "\n"
            updated_bib = insert_bibtex_entry(bib_text, normalized_key, bib_entry)
            atomic_write_utf8(BLL_DOCUMENT_FILE, updated, newline)
            atomic_write_utf8(REFERENCES_BIB_FILE, updated_bib, bib_newline)
        except DuplicateReferenceError as error:
            messagebox.showwarning("Duplicate reference", str(error), parent=self)
            return
        except (OSError, UnicodeError, ValueError) as error:
            messagebox.showerror("Could not save reference", str(error), parent=self)
            return
        self.reference_status_var.set(
            f"Saved reference [@{normalized_key}] to {BLL_DOCUMENT_FILE.name} and {REFERENCES_BIB_FILE.name}."
        )

    def _build_stats_tab(self) -> None:
        self.stats_tab.columnconfigure(0, weight=1)
        preview = ttk.LabelFrame(self.stats_tab, text="Current calculated values")
        preview.grid(row=0, column=0, sticky="new", padx=12, pady=12)
        preview.columnconfigure(1, weight=1)

        self.stats_hours_var = tk.StringVar(value="Not calculated")
        self.stats_lines_var = tk.StringVar(value="Not calculated")
        self.stats_pages_var = tk.StringVar(value="Not calculated")
        self.stats_details_var = tk.StringVar()
        rows = (
            ("Hours worked:", self.stats_hours_var),
            ("Non-empty lines in bll.md:", self.stats_lines_var),
            ("Estimated document pages:", self.stats_pages_var),
        )
        for row, (label, variable) in enumerate(rows):
            ttk.Label(preview, text=label).grid(
                row=row, column=0, sticky="w", padx=8, pady=6
            )
            ttk.Label(preview, textvariable=variable).grid(
                row=row, column=1, sticky="w", padx=8, pady=6
            )

        ttk.Separator(preview).grid(
            row=len(rows), column=0, columnspan=2, sticky="ew", padx=8, pady=6
        )
        ttk.Label(
            preview,
            textvariable=self.stats_details_var,
            justify="left",
            wraplength=800,
        ).grid(
            row=len(rows) + 1,
            column=0,
            columnspan=2,
            sticky="w",
            padx=8,
            pady=6,
        )

        explanation = (
            f"Page estimate: visible text / {TEXT_CHARACTERS_PER_PAGE:,} characters "
            f"+ {IMAGE_PAGE_WEIGHT:g} page per image referenced by bll.md, rounded up."
        )
        ttk.Label(
            self.stats_tab, text=explanation, wraplength=900, justify="left"
        ).grid(row=1, column=0, sticky="w", padx=16, pady=(0, 10))

        buttons = ttk.Frame(self.stats_tab)
        buttons.grid(row=2, column=0, sticky="ew", padx=12, pady=8)
        self.stats_status_var = tk.StringVar(
            value="Previewing does not modify README.md."
        )
        ttk.Label(buttons, textvariable=self.stats_status_var).pack(side="left")
        ttk.Button(buttons, text="Refresh", command=self._refresh_stats).pack(
            side="right", padx=(6, 0)
        )
        ttk.Button(
            buttons, text="Update README", command=self._write_stats_to_readme
        ).pack(side="right")
        self.current_stats: StatsSnapshot | None = None

    def _refresh_stats(self) -> bool:
        try:
            stats = calculate_stats()
        except (OSError, UnicodeError, ValueError) as error:
            self.current_stats = None
            self.stats_status_var.set(f"Could not calculate stats: {error}")
            return False
        self.current_stats = stats
        self.stats_hours_var.set(stats.hours_label)
        self.stats_lines_var.set(str(stats.nonempty_lines))
        self.stats_pages_var.set(str(stats.estimated_pages))
        details = (
            f"Visible text: {stats.visible_characters:,} characters "
            f"({stats.text_page_equivalent:.2f} pages)\n"
            f"Images: {stats.image_count} "
            f"({stats.image_page_equivalent:.2f} page equivalent)"
        )
        if stats.citations is not None:
            citations = stats.citations
            details += (
                f"\nCitations: {len(citations.cited_keys)} unique keys "
                f"({citations.inline_occurrences} inline uses) / "
                f"{len(citations.defined_keys)} defined in References"
            )
            if citations.missing_references:
                details += f"\nMissing references: {', '.join(citations.missing_references)}"
            if citations.unused_references:
                details += f"\nUnused references: {', '.join(citations.unused_references)}"
            if citations.legacy_numeric_citations:
                details += f"\nLegacy numeric citations: {', '.join(citations.legacy_numeric_citations)}"
            if citations.bib_missing_keys:
                details += f"\nMissing in {REFERENCES_BIB_FILE.name}: {', '.join(citations.bib_missing_keys)}"
        if stats.ignored_log_headings:
            details += (
                f"\nIgnored incomplete or malformed Logbuch headings: "
                f"{stats.ignored_log_headings}"
            )
        self.stats_details_var.set(details)
        self.stats_status_var.set("Preview refreshed; README.md is unchanged.")
        return True

    def _write_stats_to_readme(self) -> None:
        if not self._refresh_stats() or self.current_stats is None:
            messagebox.showerror(
                "Could not update README",
                self.stats_status_var.get(),
                parent=self,
            )
            return
        try:
            update_readme_stats(README_FILE, self.current_stats)
        except (OSError, UnicodeError, ValueError) as error:
            messagebox.showerror("Could not update README", str(error), parent=self)
            return
        self.stats_status_var.set(f"Updated the Stats block in {README_FILE}.")
        messagebox.showinfo(
            "README updated",
            "The three configured statistics were updated successfully.",
            parent=self,
        )

    def _on_tab_changed(self, _event: tk.Event) -> None:
        if self.notebook.select() == str(self.stats_tab):
            self._refresh_stats()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--check-citations" in args:
        text, _ = read_utf8(BLL_DOCUMENT_FILE)
        bib_text = read_utf8(REFERENCES_BIB_FILE)[0] if REFERENCES_BIB_FILE.exists() else None
        report = analyze_citations(text, bib_text)
        print(
            f"Inline citations: {report.inline_occurrences} occurrences "
            f"({len(report.cited_keys)} unique keys)"
        )
        print(f"References defined in {BLL_DOCUMENT_FILE.name}: {len(report.defined_keys)}")
        if bib_text is not None:
            print(f"Entries defined in {REFERENCES_BIB_FILE.name}: {len(extract_bibtex_keys(bib_text))}")
        if report.missing_references:
            print("Missing in References:", ", ".join(report.missing_references))
        if report.unused_references:
            print("Unused in References:", ", ".join(report.unused_references))
        if report.legacy_numeric_citations:
            print("Legacy numeric citations:", ", ".join(report.legacy_numeric_citations))
        if report.bib_missing_keys:
            print(f"Missing in {REFERENCES_BIB_FILE.name}:", ", ".join(report.bib_missing_keys))
        if report.bib_extra_keys:
            print(f"Extra in {REFERENCES_BIB_FILE.name}:", ", ".join(report.bib_extra_keys))
        if report.is_clean:
            print("Status: OK (all inline citations, References entries, and BibLaTeX keys match).")
            return 0
        return 1
    app = DocumentationHelper()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
