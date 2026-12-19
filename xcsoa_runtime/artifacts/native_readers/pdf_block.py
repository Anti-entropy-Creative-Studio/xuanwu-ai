"""Recover a reviewed R02.1 MuPDF text block from original PDF bytes."""
from hashlib import sha256
import re

from .document import arg_keys

# The text projection rule used by the reviewed R02.1 PDF generator.
CREDIT = re.compile(r"adapted (?:from|with)|reprinted (?:from|with)|reproduced (?:from|with)|"
                    r"by permission|courtesy of|image credit|image source|photograph by|photo by", re.I)


def read_pdf_block(data, locator):
    import pymupdf
    arg_keys(locator, ("page", "native_block", "native_text_digest", "char_limit", "enforce_author_text"), ("page", "native_block"))
    number, block = locator["page"], locator["native_block"]
    cap = locator.get("char_limit", 4000)
    if type(number) is not int or type(block) is not int or block < 0 or type(cap) is not int or not 1 <= cap <= 20000:
        raise ValueError("INVALID_PDF_BLOCK_LOCATOR")
    with pymupdf.open(stream=data, filetype="pdf") as document:
        if not 1 <= number <= len(document):
            raise ValueError("INVALID_PHYSICAL_PAGE")
        page = document[number - 1]
        flags = pymupdf.TEXTFLAGS_DICT & ~pymupdf.TEXT_PRESERVE_IMAGES
        rows = page.get_text("dict", flags=flags, sort=False)["blocks"]
        selected = next((row for row in rows if row["number"] == block and row["type"] == 0), None)
        if selected is None:
            return {"state":"NEED_SOURCE","missing":["native text block"],"physical_page":number,"native_block":block}
        text = "\n".join("".join(span["text"] for span in line["spans"]) for line in selected["lines"])
        if locator.get("enforce_author_text") and CREDIT.search(text):
            return {"state":"LOCATOR_ONLY", "physical_page":number, "native_block":block,
                    "scope":"third-party credit"}
        digest = sha256(text.encode()).hexdigest()
        if locator.get("native_text_digest",digest) != digest:
            raise ValueError("PDF_BLOCK_EDITION_OR_PARSER_MISMATCH")
        rect = pymupdf.Rect(selected["bbox"])
        # Source-derived transform. A MuPDF top-left rectangle is never sent
        # unchanged to PDFium, whose read and render API uses PDF user space.
        # MuPDF reports a zero-origin matrix for rotated cropped pages. The
        # block geometry is unrotated, so read the transform on the ephemeral
        # page at rotation zero. The source bytes are never written.
        if page.rotation:
            page.set_rotation(0)
        pdf_rect = rect * ~page.transformation_matrix
        return {"state":"NATIVE_TEXT","physical_page":number,"native_block":block,
                "pdf_page_label":page.get_label() or None,"text":text[:cap],"truncated":len(text)>cap,
                "native_text_digest":digest,"char_count":len(text),"layer":"native",
                "coord_space":"unrotated_mupdf_points_topleft_xyxy","bbox":list(rect),
                "pdf_user_bbox":list(pdf_rect),"reading_order":"engine_order_unverified"}
