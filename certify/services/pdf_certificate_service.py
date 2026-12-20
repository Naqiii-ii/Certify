"""Renders the certificate PDF (ReportLab canvas; no markup is parsed, so
user text can never inject layout or content)."""

import io
import re
from datetime import datetime, timezone

import qrcode
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.utils import ImageReader, simpleSplit
from reportlab.pdfgen import canvas

NAVY = HexColor("#142d4e")
GOLD = HexColor("#b08d3c")
GREY = HexColor("#475569")

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def clean_text(value, limit):
    """Single-line, control-character-free, length-limited text."""
    return _CONTROL.sub(" ", str(value or "")).strip()[:limit]


def qr_png_bytes(url):
    buffer = io.BytesIO()
    qrcode.make(url).save(buffer, format="PNG")
    return buffer.getvalue()


def _centered(pdf, text, y, font, size, color=NAVY, max_width=None):
    width, _ = landscape(A4)
    pdf.setFont(font, size)
    pdf.setFillColor(color)
    lines = simpleSplit(text, font, size, max_width or width - 160)
    for line in lines:
        pdf.drawCentredString(width / 2, y, line)
        y -= size + 4
    return y


def render_certificate_pdf(data, verification_url):
    """Return the PDF bytes for `data` (dict of already-validated fields)."""

    width, height = landscape(A4)
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=landscape(A4), invariant=0)
    pdf.setTitle("Certificate " + data["certificate_id"])
    pdf.setAuthor(clean_text(data["university"], 150))
    pdf.setSubject("Digitally verifiable academic certificate")

    # Frame
    pdf.setStrokeColor(NAVY)
    pdf.setLineWidth(6)
    pdf.rect(24, 24, width - 48, height - 48)
    pdf.setStrokeColor(GOLD)
    pdf.setLineWidth(1.5)
    pdf.rect(36, 36, width - 72, height - 72)

    y = height - 96
    y = _centered(pdf, clean_text(data["university"], 150).upper(),
                  y, "Helvetica-Bold", 22)
    y = _centered(pdf, "CERTIFICATE", y - 18, "Times-Bold", 40, GOLD)
    y = _centered(pdf, "This is to certify that", y - 14, "Times-Italic", 16, GREY)
    y = _centered(pdf, clean_text(data["student_name"], 120), y - 12,
                  "Times-Bold", 32)
    y = _centered(pdf, "has been awarded", y - 10, "Times-Italic", 16, GREY)
    y = _centered(pdf, clean_text(data["degree"], 150), y - 8,
                  "Helvetica-Bold", 22)
    y = _centered(pdf, clean_text(data["program"], 150), y - 6,
                  "Helvetica", 16)

    extras = []
    if data.get("graduation_year"):
        extras.append(f"Graduation year: {data['graduation_year']}")
    if data.get("grade"):
        extras.append(f"Grade / CGPA: {clean_text(data['grade'], 40)}")
    if extras:
        _centered(pdf, "   |   ".join(extras), y - 10, "Helvetica", 13, GREY)

    # Footer block
    pdf.setFont("Helvetica", 11)
    pdf.setFillColor(GREY)
    pdf.drawString(80, 118, f"Date of issue: {data['issue_date']}")
    pdf.drawString(80, 100, "Certificate ID:")
    pdf.setFont("Courier-Bold", 12)
    pdf.setFillColor(NAVY)
    pdf.drawString(165, 100, data["certificate_id"])
    pdf.setFont("Helvetica", 9)
    pdf.setFillColor(GREY)
    pdf.drawString(80, 74, "Authenticity can be verified online by scanning the "
                           "QR code or entering the ID on the CERTIFY website.")
    pdf.drawString(80, 62, verification_url[:110])

    pdf.drawImage(ImageReader(io.BytesIO(qr_png_bytes(verification_url))),
                  width - 190, 56, 110, 110)
    pdf.setFont("Helvetica", 8)
    pdf.drawCentredString(width - 135, 46, "Scan to verify")

    pdf.showPage()
    pdf.save()
    return buffer.getvalue()


def today_utc():
    return datetime.now(timezone.utc).strftime("%d %B %Y")
