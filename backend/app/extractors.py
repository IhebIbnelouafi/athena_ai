import io
import re
from email import policy
from email.parser import BytesParser
from .schemas import Anchor, Extracted
import pytesseract
from bs4 import BeautifulSoup
from PIL import Image
from pypdf import PdfReader

from .schemas import Extracted

URL_PATTERN = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
MAX_PDF_PAGES = 20      # protection against huge files
MAX_TEXT_CHARS = 15000  # protection against huge prompts
MAX_PIXELS = 20_000_000   # about 5000 x 4000: protection against decompression bombs


def _unique(items: list[str]) -> list[str]:
    # remove duplicates but keep the original order
    return list(dict.fromkeys(items))


def extract_eml(data: bytes) -> Extracted:
    msg = BytesParser(policy=policy.default).parsebytes(data)

    part = msg.get_body(preferencelist=("plain", "html"))
    text = part.get_content() if part else ""
    links: list[str] = []
    anchors: list[Anchor] = []

    if part is not None and part.get_content_type() == "text/html":
        soup = BeautifulSoup(text, "html.parser")
        for a in soup.find_all("a", href=True)[:200]:      # cap: a mail with 5000 links must not slow us
            anchors.append(Anchor(text=a.get_text(" ", strip=True), href=a["href"]))
        links += [a.href for a in anchors]
        text = soup.get_text(" ", strip=True)

    links += URL_PATTERN.findall(text)

    attachments = [
        p.get_filename() for p in msg.iter_attachments() if p.get_filename()
    ]

    # a message can carry several Authentication-Results headers: keep them all
    auth = "; ".join(str(h) for h in msg.get_all("Authentication-Results", []))

    return Extracted(
        source="email",
        sender=str(msg["From"] or ""),
        reply_to=str(msg["Reply-To"] or ""),
        subject=str(msg["Subject"] or ""),
        auth_results=auth,
        text=text,
        links=_unique(links),
        attachments=attachments,
        anchors=anchors,
    )


def extract_pdf(data: bytes) -> Extracted:
    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted:
        raise ValueError("Encrypted PDF")

    pages = list(reader.pages)[:MAX_PDF_PAGES]
    text = "\n".join((page.extract_text() or "") for page in pages)

    links: list[str] = []
    for page in pages:
        if "/Annots" in page:                    # annotations include clickable links
            for annot in page["/Annots"]:
                obj = annot.get_object()
                if "/A" in obj:
                    uri = obj["/A"].get("/URI")
                    if uri:
                        links.append(str(uri))

    links += URL_PATTERN.findall(text)
    limitations = ["PDF inspection covers extracted text and link annotations, not rendered page images or embedded files."]
    if len(reader.pages) > MAX_PDF_PAGES:
        limitations.append(f"Only the first {MAX_PDF_PAGES} PDF pages were inspected.")
    return Extracted(source="pdf", text=text, links=_unique(links), limitations=limitations)


def extract_image(data: bytes) -> Extracted:
    image = Image.open(io.BytesIO(data))                   # reads only the header: cheap
    if image.width * image.height > MAX_PIXELS:
        raise ValueError("Image too large")                # refuse BEFORE decoding the pixels
    text = pytesseract.image_to_string(image, lang="eng+fra", timeout=30)
    return Extracted(
        source="image", text=text, links=_unique(URL_PATTERN.findall(text))
    )

def extract_txt(data: bytes) -> Extracted:
    # errors="replace" turns undecodable bytes into "?" instead of crashing
    text = data.decode("utf-8", errors="replace")
    return Extracted(source="text", text=text, links=_unique(URL_PATTERN.findall(text)))


def extract(kind: str, data: bytes) -> Extracted:
    extractor = {"email": extract_eml, "pdf": extract_pdf, "image": extract_image, "text": extract_txt}[kind]
    result = extractor(data)
    if len(result.text.strip()) > MAX_TEXT_CHARS:
        result.limitations.append(f"Text was truncated at {MAX_TEXT_CHARS} characters.")
    result.text = result.text.strip()[:MAX_TEXT_CHARS]
    return result


def to_llm_text(e: Extracted) -> str:
    # Turn the structured data into one block of text for the AI.
    lines = []
    if e.sender:
        lines.append(f"From: {e.sender}")
    if e.reply_to:
        lines.append(f"Reply-To: {e.reply_to}")
    if e.subject:
        lines.append(f"Subject: {e.subject}")
    if e.auth_results:
        lines.append(f"Authentication-Results: {e.auth_results}")
    if e.attachments:
        lines.append("Attachments: " + ", ".join(e.attachments))
    lines += ["", e.text]
    if e.links:
        lines += ["", "Links found:"] + [f"- {link}" for link in e.links]
    return "\n".join(lines)