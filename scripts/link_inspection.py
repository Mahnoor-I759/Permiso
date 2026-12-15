"""Inspect URL text and decode QR images locally."""

from io import BytesIO
from ipaddress import ip_address
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from PIL import Image

IMAGE_LIMIT = 5 * 1024**2
PIXEL_LIMIT = 12_000_000
HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "is.gd", "ow.ly", "rebrand.ly"}
REDIRECT_KEYS = {"continue", "dest", "destination", "next", "redirect", "redirect_uri", "return", "returnurl", "target", "url"}
DOWNLOAD_SUFFIXES = {".apk", ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".js", ".vbs"}
QR_ACTIONS = {
    "wifi": "This QR code contains Wi-Fi connection settings.",
    "sms": "This QR code can open a text message composer.",
    "smsto": "This QR code can open a text message composer.",
    "tel": "This QR code can open a phone dialer.",
    "intent": "This QR code contains an Android app-launch request.",
    "market": "This QR code can open an app-store listing.",
}


def classify_url(value):
    def unsupported(reason):
        return {"classification": "Unsupported URL", "reasons": [reason]}

    value = value.strip()
    if not value or len(value) > 4096 or any(
        char.isspace() or ord(char) < 32 or ord(char) == 127 or char == "\\"
        for char in value
    ):
        return unsupported("Enter a complete URL of up to 4,096 characters without spaces or backslashes.")
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return unsupported("Enter an absolute HTTP or HTTPS URL.")
        port = parsed.port
        host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    except ValueError:
        return unsupported("The URL contains an invalid host or port.")

    reasons = []
    try:
        ip_address(host)
    except ValueError:
        labels = host.split(".")
        if len(host) > 253 or not all(HOST_LABEL.fullmatch(label) for label in labels):
            return unsupported("The URL contains an invalid host.")
        if len(labels) < 2 or labels[-1].isdigit():
            reasons.append("The URL uses a local name or a nonstandard numeric host.")
        if any(label.startswith("xn--") for label in labels):
            reasons.append("The host uses an internationalized domain name. Check the spelling.")
    else:
        reasons.append("The URL uses an IP address as its host.")
    if parsed.scheme == "http":
        reasons.append("The URL uses unencrypted HTTP.")
    if parsed.username is not None:
        reasons.append("The URL contains user information before the host.")
    if port is not None and port != {"http": 80, "https": 443}[parsed.scheme]:
        reasons.append("The URL uses a nonstandard port.")
    if host in SHORTENERS:
        reasons.append("The host is a URL shortener. The final destination is unknown.")
    path = unquote(parsed.path).casefold().rstrip("/")
    if any(path.endswith(suffix) for suffix in DOWNLOAD_SUFFIXES):
        reasons.append("The URL path ends with an executable, script, or Android package extension.")
    for key, value in parse_qsl(parsed.query):
        if key.casefold() not in REDIRECT_KEYS:
            continue
        try:
            target = urlsplit(value)
            target_host = (target.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
        except ValueError:
            continue
        if (
            target.scheme in ("http", "https", "") and target_host != host
            and all(HOST_LABEL.fullmatch(label) for label in target_host.split("."))
        ):
            reasons.append(f"The {key} parameter names another host ({target_host}). Redirect behavior is unverified.")
            break
    return {
        "classification": "Review" if reasons else "No URL indicators found",
        "host": host,
        "reasons": reasons,
    }


def classify_qr_payload(payload):
    prefix = payload.strip().partition(":")[0].casefold()
    if prefix in ("http", "https"):
        return classify_url(payload)
    if ":" in payload and prefix in QR_ACTIONS:
        return {"classification": "Review", "reasons": [QR_ACTIONS[prefix]]}
    return {"classification": "Text payload", "reasons": []}


def decode_qr(data):
    import zxingcpp

    if len(data) > IMAGE_LIMIT:
        raise ValueError("The image exceeds the 5 MiB limit.")
    try:
        with Image.open(BytesIO(data), formats=("PNG", "JPEG", "WEBP")) as source:
            if source.width * source.height > PIXEL_LIMIT:
                raise ValueError("The image exceeds 12 megapixels.")
            image = source.convert("RGB")
    except (OSError, Image.DecompressionBombError) as exc:
        raise ValueError("The image could not be opened as PNG, JPEG, or WebP.") from exc
    return [code.text for code in zxingcpp.read_barcodes(image, formats=zxingcpp.BarcodeFormat.QRCode)]
