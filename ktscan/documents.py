"""Turns the HTML report into a PDF or a Word file, so that all three say the same. The web app in server/ uses this too,
so it must not need Qt. The libraries are loaded only when they are needed, because that takes a moment."""
import logging
import re
from base64 import b64decode
from io import BytesIO

NEW_COMPONENT = "{} export needs a new component. Install KTScan again to add it."
NOT_XML = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")  # characters a Word file cannot hold

# Of the columns in mm, by their number: known CVEs, and what a tool found
WIDTHS = {3: (16, 36, 118), 4: (24, 50, 50, 46)}


class DocumentError(Exception):
    """The file cannot be made. The message is written for the user."""


def to_pdf(html):
    try:
        from weasyprint import HTML
        from weasyprint.urls import URLFetcher
    except (ImportError, OSError):  # OSError if the system lacks Pango
        raise DocumentError(NEW_COMPONENT.format("PDF")) from None
    logging.getLogger("weasyprint").setLevel(logging.CRITICAL)  # it logs a damaged screenshot in full
    # Only the screenshots inside the report are loaded, never a file or an address.
    return HTML(string=html, url_fetcher=URLFetcher(allowed_protocols=["data"])).write_pdf()


def to_docx(html):
    try:
        import docx
        from lxml.html import HTMLParser, document_fromstring
    except ImportError:
        raise DocumentError(NEW_COMPONENT.format("Word")) from None
    # Without huge_tree the parser refuses large screenshots.
    page = document_fromstring(NOT_XML.sub("\ufffd", html), parser=HTMLParser(huge_tree=True, no_network=True))
    document = docx.Document()
    _Writer(document).blocks(page.body, document)
    document.core_properties.title = page.findtext(".//title")
    document.core_properties.author = "KTScan"
    file = BytesIO()
    document.save(file)
    return file.getvalue()


class _Writer:
    """Writes the few kinds of element that report.to_html uses."""

    def __init__(self, document):
        from docx.shared import Mm, Pt, RGBColor
        self.document, self.Pt = document, Pt
        section = document.sections[0]
        section.page_width, section.page_height = Mm(210), Mm(297)
        section.left_margin = section.right_margin = section.top_margin = section.bottom_margin = Mm(20)
        self.Mm, self.width = Mm, Mm(170)
        document.styles["Normal"].font.name, document.styles["Normal"].font.size = "Calibri", Pt(10.5)
        for level in (1, 2, 3):
            document.styles[f"Heading {level}"].font.color.rgb = RGBColor.from_string("0B6B5D")

    def blocks(self, element, place):
        """The parts of an element, one below the other. place is the document or a table cell."""
        for part in element:
            if part.tag in ("h1", "h2", "h3"):
                self.inline(part, place.add_heading(level=int(part.tag[1])))
            elif part.tag in ("p", "summary"):
                self.inline(part, place.add_paragraph())
            elif part.tag == "pre":
                paragraph = place.add_paragraph()
                self.shade(paragraph._p.get_or_add_pPr(), "F4F6F5")
                self.inline(part, paragraph, code=True)
            elif part.tag == "ul":
                for item in part:
                    self.inline(item, place.add_paragraph(style="List Bullet"))
            elif part.tag == "table":
                self.table(part)
            elif part.tag == "img":
                self.picture(part)
            elif part.tag == "span":  # the severity above the title of an issue
                paragraph = place.add_paragraph()
                paragraph.paragraph_format.keep_with_next = True
                self.badge(part, paragraph)
            else:
                self.blocks(part, place)

    def inline(self, element, paragraph, bold=False, code=False):
        def write(text):
            if text:
                run = paragraph.add_run(text if code else re.sub(r"\s*\n\s*", " ", text))
                run.bold = bold or None
                if code:
                    run.font.name, run.font.size = "Courier New", self.Pt(9)
        write(element.text)
        for part in element:
            if part.tag == "br":
                paragraph.add_run().add_break()
            elif part.tag == "span":
                self.badge(part, paragraph)
            elif part.tag == "a":
                self.link(part, paragraph)
            else:
                self.inline(part, paragraph, bold or part.tag == "strong", code or part.tag == "code")
            write(part.tail)

    def badge(self, element, paragraph):
        from docx.shared import RGBColor
        background, color = re.findall(r"#(\w{6})", element.get("style"))
        run = paragraph.add_run(f"\u00a0{element.text}\u00a0")
        run.bold, run.font.color.rgb = True, RGBColor.from_string(color.upper())
        self.shade(run._r.get_or_add_rPr(), background)

    def link(self, element, paragraph):
        from docx.opc.constants import RELATIONSHIP_TYPE
        from docx.oxml.ns import qn
        from docx.oxml.shared import OxmlElement
        link = OxmlElement("w:hyperlink")
        link.set(qn("r:id"), paragraph.part.relate_to(element.get("href"), RELATIONSHIP_TYPE.HYPERLINK, is_external=True))
        run = paragraph.add_run(element.text)
        run.underline = True
        link.append(run._r)
        paragraph._p.append(link)

    def table(self, element):
        from docx.oxml.shared import OxmlElement
        rows = element.findall(".//tr")
        table = self.document.add_table(len(rows), len(rows[0]), style="Table Grid")
        table.autofit = False
        widths = [self.Mm(width) for width in WIDTHS[len(rows[0])]]
        for column, width in zip(table.columns, widths):
            column.width = width
        table.rows[0]._tr.get_or_add_trPr().append(OxmlElement("w:tblHeader"))  # repeated on each page
        for row, cells in zip(rows, table.rows):
            cells._tr.get_or_add_trPr().insert(0, OxmlElement("w:cantSplit"))
            for source, cell, width in zip(row, cells.cells, widths):
                cell.width = width
                self.inline(source, cell.paragraphs[0], bold=source.tag == "th")
        self.document.add_paragraph()

    def picture(self, element):
        try:
            picture = self.document.add_picture(BytesIO(b64decode(element.get("src").partition(",")[2])), width=self.width)
            picture._inline.set("distL", "0")  # or it sticks out of the right margin
        except Exception:  # a damaged image must not cost the rest of the report
            self.document.add_paragraph("The screenshot could not be read.")

    def shade(self, properties, color):
        from docx.oxml.ns import qn
        from docx.oxml.shared import OxmlElement
        shading = OxmlElement("w:shd")
        for name, value in (("val", "clear"), ("color", "auto"), ("fill", color)):
            shading.set(qn(f"w:{name}"), value)
        properties.append(shading)
