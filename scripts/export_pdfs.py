"""Convert project Markdown deliverables & HTML reports into styled PDFs via Microsoft Edge Headless."""
from __future__ import annotations

from pathlib import Path
import subprocess

from markdown_it import MarkdownIt


EDGE_EXE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
BASE_DIR = Path(__file__).resolve().parent.parent
REPORTS_DIR = BASE_DIR / "docs" / "reports"


def md_to_html(md_text: str, title: str) -> str:
    md = MarkdownIt("commonmark", {"breaks": True, "html": True}).enable("table")
    body = md.render(md_text)
    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<title>{title}</title>
<style>
  @page {{ size: A4; margin: 18mm 16mm; }}
  body {{ font-family: 'Segoe UI', Tahoma, Arial, sans-serif; color: #0f172a; line-height: 1.65; font-size: 13px; }}
  h1 {{ color: #0f172a; border-bottom: 3px solid #d4af37; padding-bottom: 6px; font-size: 22px; }}
  h2 {{ color: #1e293b; border-right: 4px solid #d4af37; padding-right: 10px; margin-top: 22px; font-size: 17px; }}
  h3 {{ color: #334155; font-size: 14px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 11.5px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 7px 9px; text-align: right; }}
  th {{ background: #0f172a; color: #f8fafc; }}
  tr:nth-child(even) {{ background: #f8fafc; }}
  code, pre {{ font-family: Consolas, monospace; background: #f1f5f9; border-radius: 4px; direction: ltr; unicode-bidi: embed; }}
  code {{ padding: 1px 5px; font-size: 11.5px; }}
  pre {{ padding: 10px 12px; overflow-x: auto; border: 1px solid #cbd5e1; }}
</style>
</head>
<body>{body}</body>
</html>"""


def print_html_to_pdf(html_path: Path, pdf_path: Path) -> None:
    if not EDGE_EXE.exists():
        raise RuntimeError(f"Edge browser not found at {EDGE_EXE}")
    uri = html_path.resolve().as_uri()
    subprocess.run(
        [
            str(EDGE_EXE),
            "--headless",
            "--disable-gpu",
            "--no-pdf-header-footer",
            f"--print-to-pdf={pdf_path.resolve()}",
            uri,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def main() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    tmp_dir = REPORTS_DIR / "_tmp_html"
    tmp_dir.mkdir(exist_ok=True)

    docs_map = [
        (BASE_DIR / "docs" / "05_Technical_Report_Complete.md", REPORTS_DIR / "Technical_Report_Complete.pdf", "التقرير الفني الشامل - Aegis Palace"),
        (BASE_DIR / "docs" / "02_Secure_Architecture_and_STRIDE.md", REPORTS_DIR / "STRIDE_Threat_Modeling_Report.pdf", "المخططات المعمارية ونمذجة التهديدات STRIDE"),
        (BASE_DIR / "docs" / "04_Incident_Response_and_Patch_Management.md", REPORTS_DIR / "Incident_Response_and_Patch_Plan.pdf", "خطة الاستجابة للحوادث وإدارة الترقيعات"),
        (BASE_DIR / "docs" / "03_Security_Testing_SAST_DAST_PenTest.md", REPORTS_DIR / "Security_Testing_SAST_DAST_PenTest.pdf", "تقرير الاختبار والتحقق الأمني"),
    ]

    for md_src, pdf_out, title in docs_map:
        html_str = md_to_html(md_src.read_text(encoding="utf-8"), title)
        tmp_html = tmp_dir / f"{pdf_out.stem}.html"
        tmp_html.write_text(html_str, encoding="utf-8")
        print_html_to_pdf(tmp_html, pdf_out)
        print(f"PDF generated: {pdf_out}")

    live_html = REPORTS_DIR / "live_dast_report.html"
    if live_html.exists():
        live_pdf = REPORTS_DIR / "Live_DAST_PenTest_Report.pdf"
        print_html_to_pdf(live_html, live_pdf)
        print(f"PDF generated: {live_pdf}")

    for f in tmp_dir.glob("*.html"):
        f.unlink()
    tmp_dir.rmdir()


if __name__ == "__main__":
    main()
