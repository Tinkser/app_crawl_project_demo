"""Pure-Python Coolapk X-App-Device/X-App-Token generation and request."""

from __future__ import annotations

import base64
import hashlib
import secrets
import time

import bcrypt
import requests


APP_ID = "com.coolapk.market"
APP_CODE = "2608212"
USER_AGENT = (
    "Dalvik/2.1.0 (Linux; U; Android 12; Pixel 5 Build/SQ3A.220705.003.A1) "
    "(#Build; google; Pixel 5; SQ3A.220705.003.A1; 12) "
    "+CoolMarket/16.6.1-2608212-community"
)


# libauth.so .rodata 0x408e6: Base64 -> XOR 0x5a gives the rotating table.
_TOKEN_TABLE_B64 = (
    "Dg4YDxUcCykLah82Fg8XMQ0eHzALCR8pDyMfNxYeFBsPI2seChwDLxMjajMXDxdvEyAYDxAcOS4XIzEyFw8LaxAJax4VCQ8iFyAyCxYMFy0MamopEyMyCRcOCykNDhweCBwfLQtqCAwXCQsxDwlqMBEJFy4QHjIDFgwLMQ8wHyARCQspF2oYDBYOCy0PM2pqFAkXKRdoGAIWDBc2EBlrHhQcNhQWGQtqDQ4fIBYJCyILah8yFh8XNhMwHyARHDktFyBqNhYzFB8MIB8wCgkDLxQeMTEWHBctDDMiDhEcMS4LIDICFhwXKQ0ZbjAWCQMuD2gYDg4OG2oWHB8vFyAyDhYwFzITMBweFxwXKRNqGAwWGQsxDxktIBAJEykTIBgJFx8XYg8ZIh8WCRMuE2gYCxYPCzUPI2owFhwXKRMjDzEXHAstDDFqLggZIgMXDhc2EBluahQJHy0PaggLFhwXMhMzajEUCRctD2gYCxYwFD0PIy0wFRwfKRQZIg4WHxctDRkiDxYJHy4TIwgOFh4UGBMjamoQHAAUFw8XKQ8eGB8QHD0uFBlqMRYeCzENGWseFxwXIggZMTAWDBdqDDMiDhccPSITI2o3FgwXIhAJaiAQHAsiF2gYCxYJC24NDhgeFxwXLxNqDzIOCS0gChw9LggeGAgXHhQfDwlqMBUcAy8QHjE2FwkLag8gGyAUCRctCB4xMRcOFzEMCSIPFxwLLggZIgMXDhQcEyMiHxYcAykTIA8yFjMLagxqaiIUGSIMFhkXagwjbiAQHA8iFBkiDhYcC24MI24wAxwDIhAeDzAWDxctDyAcHgocEykXah82Fh4XKQweG2oVCRcvFBkxNxYfCzEMMyIfFwkQFBYOFzUPMy0gFhw5Lg9qCAsWMwstDA4cHhAJDy0PIzEwFw8XMhMjaiATCQ8pE2ofMBcOFy0PCWsPFBw5IggeHzYWDwsuEAluMRQcEykTIDIADg4YDgMcHy0LIwgDFgkXNhMJbmoWHD0pDB4IABYPCzUNDhgeCxwDLggZIg0WMBQfDB4YHhccMS4UHg82FhwLbgwJaw8QHD0tFyAIDRYeC24PD2otCyNqNxYPC24NCWsOFwkXKQ8jDzMXDxQbDwkiDxYcAy8TaggPFjMXKQ0eHB8WHBciE2gYCxYMF2oNCW4xFRw5LRdqCAIWDBc1DRlqMBEcHyIWGRdqDDMiDhQcGy4IHggNFg8LNhAZaw4QHBstFBkiPQMb"
)
_TOKEN_TABLE = bytes(value ^ 0x5A for value in base64.b64decode(_TOKEN_TABLE_B64))


def token_table(clock: int, version_code: int) -> bytes:
    """Recover the native rotating table and select its 128-byte window."""
    offset = ((int(clock) + int(version_code)) % 100) * 4 + 0x80
    return _TOKEN_TABLE[offset:offset + 0x80]


def generate_device_header(aid: str | None = None, mac: str = "",
                           manufacturer: str = "Google", brand: str = "google",
                           model: str = "Pixel 5",
                           build_number: str = "SQ3A.220705.003.A1") -> str:
    """Generate the real ``X-App-Device`` field layout used by Coolapk.

    Native/Java constructs nine ``; `` separated fields, Base64 encodes the
    UTF-8 bytes without padding, then reverses the complete Base64 string.
    """
    if aid is None:
        aid = secrets.token_urlsafe(27)
    fields = (aid, "", "", mac, manufacturer, brand, model, build_number, "null")
    plain = "; ".join(fields).encode("utf-8")
    return base64.b64encode(plain).decode("ascii").rstrip("=")[::-1]


def decode_device_header(value: str) -> str:
    """Decode an ``X-App-Device`` value for verification/debugging."""
    encoded = value[::-1]
    return base64.b64decode(encoded + "=" * ((-len(encoded)) % 4)).decode("utf-8")


def generate_app_token(device: str, timestamp: int | str, *, app_id: str = APP_ID,
                       app_code: str = APP_CODE, clock: int | None = None) -> str:
    """Generate the recovered v3 token pipeline from request/device context."""
    if clock is None:
        clock = int(timestamp)
    window = token_table(clock, int(app_code))
    rotating = base64.b64decode(window + b"=" * ((-len(window)) % 4))
    device_md5 = hashlib.md5(device.encode("utf-8")).hexdigest()
    material = b"&".join((
        app_id.encode("utf-8"), rotating, device_md5.encode("ascii"),
        str(timestamp).encode("ascii"), app_code.encode("ascii"),
    ))
    password = hashlib.md5(base64.b64encode(material)).hexdigest().encode("ascii")
    material_md5 = hashlib.md5(material).hexdigest()
    salt_seed = base64.b64encode(
        f"{int(timestamp):x}/{material_md5}".encode("ascii")
    ).decode("ascii").rstrip("=")
    salt_body = salt_seed.replace("+", ".")[:22]
    bcrypt_alphabet = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    last_index = bcrypt_alphabet.index(salt_body[-1]) & 0x30
    salt_body = salt_body[:-1] + bcrypt_alphabet[last_index]
    salt = ("$2y$04$" + salt_body).encode("ascii")
    hashed = bcrypt.hashpw(password, salt)
    if hashed.startswith(b"$2b$"):
        hashed = b"$2y$" + hashed[4:]
    return "v3" + base64.b64encode(hashed).decode("ascii").rstrip("=")




if __name__ == "__main__":
    timestamp = str(int(time.time()))
    device = generate_device_header()
    headers = {
        "User-Agent": USER_AGENT,
        "X-Requested-With": "XMLHttpRequest",
        "X-Sdk-Int": "32",
        "X-Sdk-Locale": "zh-CN",
        "X-App-Id": APP_ID,
        "X-App-Version": "16.6.1",
        "X-App-Code": APP_CODE,
        "X-Api-Version": "16",
        "X-Dark-Mode": "1",
        "X-App-Channel": "xiaomi",
        "X-App-Mode": "community",
        "X-App-Supported": APP_CODE,
        "X-App-Device": device,
        "X-App-Token": generate_app_token(device, timestamp),
    }
    resp = requests.get(
        "https://api.coolapk.com/v6/main/init",
        params={"exp": "0", "t": timestamp},
        headers=headers,
        timeout=20,
    )
    print(resp.text)
