"""Generate and inspect QR codes without opening their contents."""
from io import BytesIO
from ipaddress import IPv4Address
import re
import socket

import cv2
import numpy as np
from PIL import Image

from src.url_features import normalize_url

MAX_QR_IMAGE_BYTES = 50 * 1024 * 1024
MAX_QR_IMAGE_PIXELS = 16_000_000
QR_CONTENT_TYPES = (
    (("http://", "https://"), "Web address"),
    (("wifi:",), "Wi-Fi configuration"),
    (("begin:vcard", "mecard:"), "Contact card"),
    (("mailto:", "matmsg:"), "Email address or message"),
    (("sms:", "smsto:", "mms:", "mmsto:"), "Text message"),
    (("tel:",), "Telephone link"),
    (("geo:",), "Location link"),
    (("begin:vevent", "begin:vcalendar"), "Calendar event"),
    (("upi:", "bitcoin:", "ethereum:"), "Payment or wallet link"),
)


def local_app_url(port: int, base_path: str = "") -> str:
    try:
        addresses = socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        return ""
    for address in map(IPv4Address, addresses):
        if address.is_private and not (address.is_loopback or address.is_link_local or address.is_unspecified):
            return f"http://{address}:{port}/{base_path.strip('/')}"
    return ""


def make_link_qr(url: str) -> bytes:
    url = normalize_url(url)
    try:
        code = cv2.QRCodeEncoder_create().encode(url)
        code = cv2.copyMakeBorder(code, 4, 4, 4, 4, cv2.BORDER_CONSTANT, value=255)
        scale = max(1, 300 // code.shape[0])
        code = cv2.resize(code, None, fx=scale, fy=scale, interpolation=cv2.INTER_NEAREST)
        encoded, png = cv2.imencode(".png", code)
    except cv2.error as error:
        raise ValueError("Could not create a QR code for this app address.") from error
    if not encoded:
        raise ValueError("Could not create a QR code for this app address.")
    return png.tobytes()


def decode_qr_payload(data: bytes) -> str:
    if len(data) > MAX_QR_IMAGE_BYTES:
        raise ValueError("Choose an image of 50 MB or less.")

    try:
        with Image.open(BytesIO(data), formats=("PNG", "JPEG")) as image:
            if image.width * image.height > MAX_QR_IMAGE_PIXELS:
                raise ValueError("Choose an image of 16 megapixels or less.")
            grayscale = image.convert("L")
            if "A" in image.getbands() or "transparency" in image.info:
                alpha = image.convert("RGBA").getchannel("A")
                grayscale = Image.composite(grayscale, Image.new("L", image.size, 255), alpha)
        payload, _, _ = cv2.QRCodeDetector().detectAndDecode(np.asarray(grayscale))
    except (OSError, Image.DecompressionBombError) as error:
        raise ValueError("Could not read the image. Choose a valid PNG or JPEG file.") from error
    except (cv2.error, UnicodeDecodeError) as error:
        raise ValueError("Could not read the QR code. Try a clear image of one QR code.") from error

    payload = payload.strip()
    if not payload:
        raise ValueError("No readable QR code found. Try a clear image of one QR code.")
    return payload


def classify_qr_payload(payload: str) -> str:
    content = payload.casefold()
    for prefixes, label in QR_CONTENT_TYPES:
        if content.startswith(prefixes):
            return label
    if re.match(r"^[a-z][a-z0-9+.-]*://", content):
        return "Other link type"
    return "Plain text"


def decode_qr_url(data: bytes) -> str:
    url = decode_qr_payload(data)
    if classify_qr_payload(url) != "Web address":
        raise ValueError("The QR code must contain a link starting with http:// or https://.")
    return url
