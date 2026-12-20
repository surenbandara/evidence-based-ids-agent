"""Print the report to PDF (A4) with headless Chrome: python3 docs/final-report/build_pdf.py

Converts the subset of Markdown the report uses (headings, paragraphs, nested bullet lists, tables, images, bold,
italics, code and links) to HTML, then prints docs/final-report/report.pdf and reports its page count, and the page
on which the references start (the page limit excludes references and appendices).
"""
import html
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
CSS = """
@page { size: A4; margin: 17mm 17mm 17mm 17mm; }
body { font-family: 'Liberation Serif', 'Times New Roman', serif; font-size: 10.5pt; line-height: 1.28; color: #111; }
h1 { font-size: 15pt; margin: 0 0 4pt; } h2 { font-size: 12pt; margin: 9pt 0 3pt; }
h3 { font-size: 10.8pt; margin: 7pt 0 2pt; } p { margin: 3pt 0; } ul, ol { margin: 2pt 0; padding-left: 15pt; }
li { margin: 0.5pt 0; } table { border-collapse: collapse; margin: 4pt 0; font-size: 9.3pt; }
td, th { border: 0.6pt solid #999; padding: 1.5pt 4pt; vertical-align: top; } th { background: #eee; }
img { display: block; max-width: 100%; max-height: 62mm; margin: 4pt auto; } code { font-size: 9.3pt; }
.refs { page-break-before: always; }
"""


def inline(s: str) -> str:
    s = html.escape(s, quote=False)
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"<i>\1</i>", s)
    s = re.sub(r"&lt;(https?://[^&]+)&gt;", r'<a href="\1">\1</a>', s)
    return s


def convert(md: str) -> str:
    out, para, lists = [], [], []  # lists: stack of indents

    def flush_para():
        if para:
            out.append("<p>" + inline(" ".join(para)) + "</p>")
            para.clear()

    def close_lists(to: int = -1):
        while lists and lists[-1] > to:
            lists.pop()
            out.append("</li></ul>")

    lines = md.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            flush_para()
            i += 1
            continue
        if stripped.startswith("|"):
            flush_para(); close_lists()
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            out.append("<table>")
            for k, r in enumerate(rows):
                if k == 1 and all(re.fullmatch(r":?-+:?", c) for c in r):
                    continue
                tag = "th" if k == 0 else "td"
                out.append("<tr>" + "".join(f"<{tag}>{inline(c)}</{tag}>" for c in r) + "</tr>")
            out.append("</table>")
            continue
        m = re.match(r"(#{1,3}) (.*)", stripped)
        if m and not line.startswith(" "):
            flush_para(); close_lists()
            level = len(m.group(1))
            cls = ' class="refs"' if m.group(2).startswith("References") else ""
            out.append(f"<h{level}{cls}>{inline(m.group(2))}</h{level}>")
            i += 1
            continue
        m = re.match(r"!\[([^\]]*)\]\(([^)]+)\)", stripped)
        if m:
            flush_para(); close_lists()
            out.append(f'<img src="{(HERE / m.group(2)).as_uri()}" alt="{html.escape(m.group(1))}">')
            i += 1
            continue
        m = re.match(r"( *)(?:[-*]|\d+\.) (.*)", line)
        if m:
            flush_para()
            indent = len(m.group(1))
            if lists and indent == lists[-1]:
                out.append("</li><li>")
            elif lists and indent < lists[-1]:
                close_lists(indent)
                out.append("</li><li>" if lists and lists[-1] == indent else "<ul><li>")
                if not lists or lists[-1] != indent:
                    lists.append(indent)
            else:
                out.append("<ul><li>")
                lists.append(indent)
            text = [m.group(2)]
            i += 1
            while i < len(lines) and lines[i].strip() and not re.match(r" *(?:[-*]|\d+\.) ", lines[i]) \
                    and not lines[i].strip().startswith("|") and lines[i].startswith(" "):
                text.append(lines[i].strip())
                i += 1
            out.append(inline(" ".join(text)))
            continue
        close_lists()
        para.append(stripped)
        i += 1
    flush_para(); close_lists()
    return "\n".join(out)


def main() -> None:
    md = (HERE / "report.md").read_text()
    page = HERE / "report.html"
    page.write_text(f"<!DOCTYPE html><html><head><meta charset='utf-8'><style>{CSS}</style></head><body>"
                    f"{convert(md)}</body></html>")
    pdf = HERE / "report.pdf"
    subprocess.run(["google-chrome", "--headless", "--disable-gpu", "--no-pdf-header-footer",
                    f"--print-to-pdf={pdf}", page.as_uri()], check=True, capture_output=True)
    data = pdf.read_bytes()
    pages = len(re.findall(rb"/Type\s*/Page[^s]", data))
    print(f"{pdf}: {pages} pages (references start on a new page)")
    page.unlink()


if __name__ == "__main__":
    sys.exit(main())
