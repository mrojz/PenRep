"""Tiny markdown subset shared by the DOCX and PDF renderers.

Supported: paragraphs (blank-line separated), bullet lists (- or *), numbered lists (1.),
fenced code blocks (```), **bold** and `inline code`.
"""
import re
from dataclasses import dataclass, field

_INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`)")
_BULLET = re.compile(r"^\s*[-*]\s+(.*)$")
_NUMBERED = re.compile(r"^\s*(\d+)[.)]\s+(.*)$")


@dataclass
class Run:
    text: str
    bold: bool = False
    code: bool = False


@dataclass
class Block:
    kind: str  # paragraph | bullet | numbered | code
    runs: list[Run] = field(default_factory=list)
    text: str = ""  # raw text for code blocks
    number: str = ""


def parse_inline(text: str) -> list[Run]:
    runs: list[Run] = []
    for part in _INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            runs.append(Run(part[2:-2], bold=True))
        elif part.startswith("`") and part.endswith("`") and len(part) > 2:
            runs.append(Run(part[1:-1], code=True))
        else:
            runs.append(Run(part))
    return runs


def parse_blocks(text: str | None) -> list[Block]:
    if not text:
        return []
    blocks: list[Block] = []
    paragraph: list[str] = []
    lines = text.replace("\r\n", "\n").split("\n")

    def flush():
        if paragraph:
            blocks.append(Block("paragraph", parse_inline("\n".join(paragraph))))
            paragraph.clear()

    i = 0
    while i < len(lines):
        line = lines[i]
        if line.strip().startswith("```"):
            flush()
            i += 1
            code: list[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i])
                i += 1
            blocks.append(Block("code", text="\n".join(code)))
        elif not line.strip():
            flush()
        elif m := _BULLET.match(line):
            flush()
            blocks.append(Block("bullet", parse_inline(m.group(1))))
        elif m := _NUMBERED.match(line):
            flush()
            blocks.append(Block("numbered", parse_inline(m.group(2)), number=m.group(1)))
        else:
            paragraph.append(line)
        i += 1
    flush()
    return blocks
