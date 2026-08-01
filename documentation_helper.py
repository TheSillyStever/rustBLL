# This script was fully created by an LLM. 
# This does not impact the framework or its quality. This is a timesaver.
# see 


from __future__ import annotations

import ctypes
import math
import os
import re
import sys
import tempfile
import tkinter as tk
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText


# =============================================================================
# USER CONFIGURATION
# Change values in this section to tune paths, form fields, defaults, or sizing.
# =============================================================================

REPOSITORY_ROOT = Path(__file__).resolve().parent
LOGBUCH_DIRECTORY = REPOSITORY_ROOT / "Yaps" / "logbuch"
LLM_USAGE_FILE = LOGBUCH_DIRECTORY / "!llm-usage.md"
BLL_DOCUMENT_FILE = REPOSITORY_ROOT / "Yaps" / "bll.md"
README_FILE = REPOSITORY_ROOT / "README.md"

DATE_FORMAT = "%d.%m.%Y"
TIME_FORMAT = "%H:%M"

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

    @property
    def hours_label(self) -> str:
        hours, minutes = divmod(self.work_minutes, 60)
        return f"{hours}h {minutes}min"


def calculate_stats(
    logbook_directory: Path = LOGBUCH_DIRECTORY,
    bll_file: Path = BLL_DOCUMENT_FILE,
) -> StatsSnapshot:
    work_minutes, ignored = calculate_work_minutes(logbook_directory)
    markdown, _ = read_utf8(bll_file)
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
        self.stats_tab = ttk.Frame(self.notebook)
        self.notebook.add(self.logbook_tab, text="Logbuch")
        self.notebook.add(self.llm_tab, text="LLM Usage")
        self.notebook.add(self.stats_tab, text="Update Stats")

        self._build_logbook_tab()
        self._build_llm_tab()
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


def main() -> None:
    app = DocumentationHelper()
    app.mainloop()


if __name__ == "__main__":
    main()
