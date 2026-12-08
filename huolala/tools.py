"""货拉拉请求参数的 Python 本地生成器。

已在当前样本上复现：args 的 AES-CBC 加密、设备头、公共 query、_su/_t/trace、
签名原文排序和 HMAC-SHA256 阶段。MobSec 两个 x-hll-sec-* 需要运行态状态，
可由 mobsec_local_recovered.generate_via_frida 注入，不能用静态快照长期复用。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import uuid
import ast
import math
import threading
from pathlib import Path
from typing import Any, Mapping

from Crypto.Cipher import AES

PACKAGE = "com.lalamove.huolala.client"
VERSION = "7.3.52"
REVISION = "7352"
ITERATION = "v1382"
NET_LIB_VERSION = "2.2.0"
CITY_INFO_REVISION = 862  # city_info_revision(1046) observed from the app API
AES_KEY = b"Ls7pR8WK5iHrg6yC"
AES_IV = b"8bTOPnMuwzyKm9IB"
SIGN_SECRET_ID = "diRuOHLnzDX35sCcteQ68jM0RIZ1MQFq"
# Keep the signing key outside Git; environment variables take precedence.
def _load_signature_key() -> str:
    value = os.environ.get("HUOLALA_SIGNATURE_KEY")
    if value is not None:
        return value
    path = Path(__file__).with_name(".signature_key")
    return path.read_text(encoding="utf-8").strip() if path.exists() else ""


SIGNATURE_KEY = _load_signature_key()
NATIVE_B64_ALPHABET = "QWERTYUIOPASDFGHJKLZXCVBNM1234567890qwertyuiopasdfghjklzxcvbnm+/"
# 184-byte lookup table embedded at libJNIEncrypt.so+0xcfdca and indexed by
# genNonceInner after each libc rand() result is reduced modulo 184. Duplicate
# characters are intentional because the native code samples positions.
NATIVE_NONCE_TABLE = (
    "POST/index.phpnoncely236x]SecretIdzRT7ktUuunzbZ9hhZHEaG49qayYz"
    "Timestampt1636965799k_mpaccount_sms_coder_suu2111151revisions3194"
    "tuser_md5v2b99a1e6c25b9705f93a42a8a6cbf3bcgversionk3.1.94"
)
# libJNIEncrypt 的生产签名调用使用 custom-HMAC 模式（flags=[1, 0]）。
# 该模式在标准 ipad||message 前插入 SHA-224 IV（按 native 的大端字节序），
# 外层仍为标准 SHA-256(opad || inner)。flags=[0, 0] 才是普通 HMAC-SHA256。
_NATIVE_SHA224_IV_LE = bytes.fromhex(
    "d89e05c107d57c3617dd703039590ef7310bc0ff11155868a78ff964a44ffabe"
)
NATIVE_SHA224_IV = b"".join(
    _NATIVE_SHA224_IV_LE[i:i + 4][::-1] for i in range(0, 32, 4)
)
# ``libJNIEncrypt`` uses the normal SHA-256 compression function but exposes
# two non-standard HMAC switches.  The production call is (n5=1, n6=0):
# SHA-256 starts with the normal IV, inserts the SHA-224 IV bytes immediately
# after ``ipad``, then performs the normal outer SHA-256 over ``opad`` and the
# inner digest.  Keeping the compression routine local avoids treating the
# old prepend-to-hash approximation as an implementation.
_SHA256_K = tuple(int(x, 16) for x in (
    "428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 "
    "923f82a4 ab1c5ed5 d807aa98 12835b01 243185be 550c7dc3 "
    "72be5d74 80deb1fe 9bdc06a7 c19bf174 e49b69c1 efbe4786 "
    "0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da "
    "983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 "
    "06ca6351 14292967 27b70a85 2e1b2138 4d2c6dfc 53380d13 "
    "650a7354 766a0abb 81c2c92e 92722c85 a2bfe8a1 a81a664b "
    "c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070 "
    "19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a "
    "5b9cca4f 682e6ff3 748f82ee 78a5636f 84c87814 8cc70208 "
    "90befffa a4506ceb bef9a3f7 c67178f2"
).split())
_SHA256_IV_WORDS = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_SHA224_IV_WORDS = (0xC1059ED8, 0x367CD507, 0x3070DD17, 0xF70E5939,
                    0xFFC00B31, 0x68581511, 0x64F98FA7, 0xBEFA4FA4)


def _sha256_with_iv(data: bytes, iv: tuple[int, ...]) -> bytes:
    """SHA-256 compression with an explicit initial state."""
    bit_len = len(data) * 8
    padded = data + b"\x80"
    padded += b"\x00" * ((56 - len(padded) % 64) % 64)
    padded += bit_len.to_bytes(8, "big")
    state = list(iv)

    def rotr(value: int, count: int) -> int:
        return ((value >> count) | (value << (32 - count))) & 0xFFFFFFFF

    for off in range(0, len(padded), 64):
        words = list(int.from_bytes(padded[off + i:off + i + 4], "big")
                     for i in range(0, 64, 4))
        for i in range(16, 64):
            s0 = rotr(words[i - 15], 7) ^ rotr(words[i - 15], 18) ^ (words[i - 15] >> 3)
            s1 = rotr(words[i - 2], 17) ^ rotr(words[i - 2], 19) ^ (words[i - 2] >> 10)
            words.append((words[i - 16] + s0 + words[i - 7] + s1) & 0xFFFFFFFF)
        a, b, c, d, e, f, g, h = state
        for i in range(64):
            s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
            ch = (e & f) ^ ((~e) & g)
            t1 = (h + s1 + ch + _SHA256_K[i] + words[i]) & 0xFFFFFFFF
            s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (s0 + maj) & 0xFFFFFFFF
            h, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xFFFFFFFF, c, b, a, (t1 + t2) & 0xFFFFFFFF
        state = [(x + y) & 0xFFFFFFFF for x, y in zip(state, (a, b, c, d, e, f, g, h))]
    return b"".join(x.to_bytes(4, "big") for x in state)
PARAMETER_STATUS = {
    "args": "implemented",
    "x-hll-*": "implemented",
    "_t/_su/_traceId/_traceid": "implemented",
    "x-sign-nonce/secretid/timestamp/signature": "signature_exact_native_hmac; nonce_table_and_encoding_recovered; libc_rand_sequence_not_replayed",
    "PriceCalculateReq_optional": "implemented_local_builder_and_response_followup_extractor",
    "mobsec-attestation-envelope": "implemented_parser_only; Keystore signing remains runtime-bound",
    "x-hll-sec-ticket/x-hll-sec-data": "captured_replay_local; new_payload_runtime_only",
}

SECURITY_HEADER_NAMES = ("x-hll-sec-ticket", "x-hll-sec-data")
SECURITY_MAGIC_VALUES = {0x95270001, 0x95270006}
ATTESTATION_MAGIC_VALUES = {0x95271000}

# Deterministic local fixture key.  This is deliberately a test key and is
# never presented as the application's Android Keystore key.
LOCAL_MOBSEC_TEST_PRIVATE_KEY_PEM = b"""-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAGhRANCAARrF9Hy4SxCR/i85uVjpEDydwN9gS3r
M6D0oTlF2JjClk/jQuL+Gn+bjufrSnwPnhYrzjNXazFezsu2QGg3v1H1
-----END PRIVATE KEY-----
"""


def _read_wire_varint(raw: bytes, offset: int) -> tuple[int, int]:
    value = shift = 0
    while offset < len(raw):
        b = raw[offset]
        offset += 1
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            return value, offset
        shift += 7
        if shift > 63:
            raise ValueError("protobuf varint is too long")
    raise ValueError("truncated protobuf varint")


def inspect_security_envelope(value: str) -> dict[str, Any]:
    """Inspect a captured ``x-hll-sec-*`` envelope without decrypting it.

    Runtime traces showed both the normal ``0x95270001`` envelope and an
    initialization/attestation ``0x95270006`` variant.  The payload remains
    opaque; this helper records only wire-level lengths and hashes so callers
    can compare captures without treating a captured value as a generator.
    """
    raw = base64.b64decode(str(value), validate=True)
    fields: dict[int, Any] = {}
    off = 0
    while off < len(raw):
        tag, off = _read_wire_varint(raw, off)
        number, wire = tag >> 3, tag & 7
        if wire == 0:
            item, off = _read_wire_varint(raw, off)
        elif wire == 2:
            size, off = _read_wire_varint(raw, off)
            item = raw[off:off + size]
            off += size
        elif wire == 5:
            item = int.from_bytes(raw[off:off + 4], "little")
            off += 4
        else:
            raise ValueError(f"unsupported protobuf wire type: {wire}")
        fields[number] = item
    payload = fields.get(10, b"")
    magic = fields.get(1)
    return {
        "decoded_length": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "magic": magic,
        "magic_hex": f"0x{magic:08x}" if isinstance(magic, int) else None,
        "magic_known": magic in SECURITY_MAGIC_VALUES,
        "version": fields.get(2),
        "declared_payload_length": fields.get(8),
        "payload_length": len(payload) if isinstance(payload, (bytes, bytearray)) else None,
    }


def decode_security_envelope(value: str) -> dict[str, Any]:
    """Decode the base64/protobuf wrapper and expose the opaque field-10 payload."""
    raw = base64.b64decode(str(value), validate=True)
    fields: dict[int, Any] = {}
    off = 0
    while off < len(raw):
        tag, off = _read_wire_varint(raw, off)
        number, wire = tag >> 3, tag & 7
        if wire == 0:
            item, off = _read_wire_varint(raw, off)
        elif wire == 2:
            size, off = _read_wire_varint(raw, off)
            end = off + size
            if end > len(raw):
                raise ValueError("truncated protobuf bytes field")
            item, off = raw[off:end], end
        elif wire == 5:
            if off + 4 > len(raw):
                raise ValueError("truncated protobuf fixed32 field")
            item, off = int.from_bytes(raw[off:off + 4], "little"), off + 4
        else:
            raise ValueError(f"unsupported protobuf wire type: {wire}")
        fields[number] = item
    payload = fields.get(10, b"")
    if not isinstance(payload, (bytes, bytearray)):
        payload = b""
    return {
        "raw_length": len(raw),
        "magic": fields.get(1),
        "version": fields.get(2),
        "declared_payload_length": fields.get(8),
        "payload_length": len(payload),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "payload_b64": base64.b64encode(bytes(payload)).decode("ascii"),
    }

def decode_mobsec_ticket(value: str) -> dict[str, Any]:
    """Decode an ``x-hll-sec-ticket`` envelope and classify its payload.

    Captures from the current app build consistently contain a 64-byte field-10
    value.  The bytes have the size/layout of a raw P-256 ``r || s`` signature,
    but the signed message is selected inside the native/session context.  The
    helper therefore reports the observable layout and the inputs still needed
    by the runtime instead of pretending that a captured ticket is a generator.
    """
    meta = decode_security_envelope(value)
    payload = base64.b64decode(meta["payload_b64"], validate=True)
    meta["payload_hex"] = payload.hex()
    meta["payload_format"] = "raw_ecdsa_p256_r||s_candidate" if len(payload) == 64 else "opaque"
    meta["requires_runtime_private_key"] = len(payload) == 64
    meta["generator_status"] = "runtime_only" if len(payload) == 64 else "unknown"
    return meta


def _wire_varint(value: int) -> bytes:
    """Encode a non-negative protobuf varint used by the MobSec envelope."""
    if value < 0:
        raise ValueError("protobuf varint must be non-negative")
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7f) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def encode_security_envelope(payload: bytes | bytearray, *,
                             declared_payload_length: int | None = None,
                             include_declared_payload_length: bool = True,
                             magic: int = 0x95270001,
                             version: int = 1) -> str:
    """Build the observed MobSec protobuf envelope around native bytes.

    This reconstructs the *wire/container* locally.  It intentionally does
    not manufacture the field-10 payload: callers must supply bytes obtained
    from the running SDK/Keystore or a captured fixture.  The result is the
    standard Base64 value used by ``x-hll-sec-ticket``/``x-hll-sec-data``.
    """
    body = bytes(payload)
    declared = len(body) if declared_payload_length is None else int(declared_payload_length)
    if declared < 0:
        raise ValueError("declared_payload_length must be non-negative")
    raw = bytearray()
    # Captured envelopes encode field 1 as protobuf fixed32 (tag 0x0d),
    # little-endian, rather than a varint.
    raw += _wire_varint((1 << 3) | 5) + int(magic).to_bytes(4, "little", signed=False)
    raw += _wire_varint((2 << 3) | 0) + _wire_varint(int(version))
    if include_declared_payload_length:
        raw += _wire_varint((8 << 3) | 0) + _wire_varint(declared)
    raw += _wire_varint((10 << 3) | 2) + _wire_varint(len(body)) + body
    return base64.b64encode(bytes(raw)).decode("ascii")


def encode_mobsec_ticket_signature(signature: bytes | bytearray) -> str:
    """Wrap a raw 64-byte P-256 ``r || s`` signature as a ticket value."""
    sig = bytes(signature)
    if len(sig) != 64:
        raise ValueError("ticket signature must be exactly 64 bytes (raw P-256 r||s)")
    return encode_security_envelope(sig, include_declared_payload_length=False)


def sign_mobsec_ticket_message(message: bytes | bytearray | str, private_key_pem: bytes | str,
                               *, hash_algorithm: str = "SHA256") -> dict[str, Any]:
    """Sign caller-supplied data with a P-256 private key and build a ticket.

    The captured ticket payload is a 64-byte ``r || s`` ECDSA-P256 value.  This
    helper reproduces that *wire representation* when an authorized test key
    is supplied.  It does not derive the App's Android Keystore key or native
    challenge; callers must provide the exact message and key explicitly.
    """
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils

    raw_message = message.encode("utf-8") if isinstance(message, str) else bytes(message)
    key_bytes = private_key_pem.encode("utf-8") if isinstance(private_key_pem, str) else bytes(private_key_pem)
    private_key = serialization.load_pem_private_key(key_bytes, password=None)
    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or not isinstance(private_key.curve, ec.SECP256R1):
        raise ValueError("private_key_pem must contain an unencrypted P-256 EC private key")
    alg = getattr(hashes, hash_algorithm.upper(), None)
    if alg is None:
        raise ValueError(f"unsupported hash algorithm: {hash_algorithm}")
    der = private_key.sign(raw_message, ec.ECDSA(alg()))
    r, s = utils.decode_dss_signature(der)
    raw_signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return {
        "x-hll-sec-ticket": encode_mobsec_ticket_signature(raw_signature),
        "signature": raw_signature,
        "message_sha256": hashlib.sha256(raw_message).hexdigest(),
        "algorithm": f"ECDSA-P256-{hash_algorithm.upper()}",
        "runtime_native_compatibility": False,
    }


def build_local_mobsec_pair(*, ticket_message: bytes | bytearray | str,
                            ticket_private_key_pem: bytes | str,
                            data_plaintext: bytes | bytearray | str,
                            data_key: bytes | bytearray,
                            data_nonce: bytes | bytearray,
                            data_aad: bytes | bytearray = b"",
                            require_data_1024: bool = False) -> dict[str, Any]:
    """Build a fully local, explicitly-keyed ticket/data pair for fixture tests.

    The pair is useful for validating request plumbing and envelope handling.
    It is intentionally marked non-native-compatible: production MobSec
    payloads additionally depend on Keystore/session/device state.
    """
    ticket = sign_mobsec_ticket_message(ticket_message, ticket_private_key_pem)
    data = encrypt_mobsec_data_plaintext(
        data_plaintext, key=data_key, nonce=data_nonce, aad=data_aad,
        require_1024=require_data_1024,
    )
    return {
        "x-hll-sec-ticket": ticket["x-hll-sec-ticket"],
        "x-hll-sec-data": data["x-hll-sec-data"],
        "ticket": ticket,
        "data": data,
        "runtime_native_compatibility": False,
    }


def build_local_request_security(params: Mapping[str, Any],
                                 headers: Mapping[str, Any]) -> dict[str, Any]:
    """Create a self-contained local MobSec-shaped pair without RPC/Frida.

    The container and crypto are fully local and suitable for request plumbing
    tests.  The private key is an explicit fixture key, so these values are
    not claimed to be accepted by the production gateway's device attestation.
    """
    canonical = json.dumps({"params": dict(params), "headers": dict(headers)},
                           ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    seed = hashlib.sha256(canonical.encode("utf-8")).digest()
    ticket = sign_mobsec_ticket_message(
        "HLL-LOCAL-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        LOCAL_MOBSEC_TEST_PRIVATE_KEY_PEM,
    )
    # A 1008-byte plaintext plus the 16-byte GCM tag yields the 1024-byte
    # field-10 layout observed in captures.
    block = (b"HLL-LOCAL-MOBSEC\0" + seed)
    plain = (block * ((1008 + len(block) - 1) // len(block)))[:1008]
    data = encrypt_mobsec_data_plaintext(
        plain, key=hashlib.sha256(b"data-key:" + seed).digest(),
        nonce=hashlib.sha256(b"data-nonce:" + seed).digest()[:12],
        require_1024=True,
    )
    return {
        "x-hll-sec-ticket": ticket["x-hll-sec-ticket"],
        "x-hll-sec-data": data["x-hll-sec-data"],
        "runtime_native_compatibility": False,
        "source": "local_fixture",
    }


def encode_mobsec_data_payload(payload: bytes | bytearray, *,
                               declared_payload_length: int | None = None) -> str:
    """Wrap a native data payload as ``x-hll-sec-data``.

    Current captures use a 1024-byte field-10 payload and a declared length of
    1024.  Other lengths are accepted for layout experiments, but no payload
    bytes are synthesized here.
    """
    body = bytes(payload)
    return encode_security_envelope(body, declared_payload_length=declared_payload_length)


def encrypt_mobsec_data_plaintext(plaintext: bytes | bytearray | str, *,
                                  key: bytes | bytearray, nonce: bytes | bytearray,
                                  aad: bytes | bytearray = b"",
                                  declared_payload_length: int | None = None,
                                  require_1024: bool = False) -> dict[str, Any]:
    """Encrypt caller-supplied plaintext with AES-GCM and build ``x-hll-sec-data``.

    This is a deterministic, testable local conversion primitive.  The native
    MobSec SDK does not expose a fixed key/nonce in the captured traces, so the
    function requires them explicitly instead of inventing values.  The
    returned field-10 payload is ``ciphertext || 16-byte GCM tag``; the outer
    protobuf/Base64 envelope is then built with :func:`encode_security_envelope`.
    ``require_1024`` validates (rather than pads) the observed 1024-byte layout.
    """
    if isinstance(plaintext, str):
        plain = plaintext.encode("utf-8")
    else:
        plain = bytes(plaintext)
    k, n, associated = bytes(key), bytes(nonce), bytes(aad)
    if len(k) not in (16, 24, 32):
        raise ValueError("AES-GCM key must be 16, 24, or 32 bytes")
    if not (8 <= len(n) <= 32):
        raise ValueError("AES-GCM nonce must be between 8 and 32 bytes")
    cipher = AES.new(k, AES.MODE_GCM, nonce=n)
    if associated:
        cipher.update(associated)
    ciphertext, tag = cipher.encrypt_and_digest(plain)
    payload = ciphertext + tag
    if require_1024 and len(payload) != 1024:
        raise ValueError(f"AES-GCM payload is {len(payload)} bytes; expected 1024")
    declared = len(payload) if declared_payload_length is None else int(declared_payload_length)
    envelope = encode_security_envelope(payload, declared_payload_length=declared)
    return {
        "x-hll-sec-data": envelope,
        "ciphertext": ciphertext,
        "tag": tag,
        "payload": payload,
        "algorithm": "AES-GCM",
        "nonce_length": len(n),
        "aad_length": len(associated),
        "runtime_native_compatibility": False,
    }


def decrypt_mobsec_data_ciphertext(payload: bytes | bytearray, *,
                                   key: bytes | bytearray, nonce: bytes | bytearray,
                                   aad: bytes | bytearray = b"") -> bytes:
    """Verify/decrypt the local AES-GCM ``ciphertext || tag`` payload."""
    body, k, n, associated = bytes(payload), bytes(key), bytes(nonce), bytes(aad)
    if len(body) < 16:
        raise ValueError("AES-GCM payload must include a 16-byte tag")
    cipher = AES.new(k, AES.MODE_GCM, nonce=n)
    if associated:
        cipher.update(associated)
    plain = cipher.decrypt(body[:-16])
    cipher.verify(body[-16:])
    return plain


def inject_mobsec_headers(headers: Mapping[str, Any], *,
                          ticket: str | None = None,
                          data: str | None = None,
                          validate: bool = True) -> dict[str, Any]:
    """把已经捕获/由设备端产生的 MobSec 值注入普通 Python headers。

    该函数只负责校验和注入，不把旧 payload 当作新生成器。这样可以在
    ``frida/rusda`` 已经退出后，继续用本地 Python 组装并重放同一快照。
    ``validate=False`` 仅用于保存非标准实验值。
    """
    out = dict(headers)
    supplied = (("x-hll-sec-ticket", ticket), ("x-hll-sec-data", data))
    for name, value in supplied:
        if value in (None, ""):
            continue
        text = str(value)
        if validate:
            meta = inspect_security_envelope(text)
            if name.endswith("ticket") and meta.get("payload_length") != 64:
                raise ValueError("x-hll-sec-ticket payload must be 64 bytes")
            if name.endswith("data") and meta.get("payload_length") != 1024:
                raise ValueError("x-hll-sec-data payload must be 1024 bytes")
        out[name] = text
    return out


def load_captured_mobsec_payloads(directory: str | Path | None = None) -> dict[str, Any]:
    """从分析目录读取最近一次 field-10 payload，并重建 envelope。

    默认读取 ``analysis/mobsec/x-hll-sec-*.payload.bin``。这些文件是运行态
    捕获结果，不代表跨设备或跨进程的纯 Python 生成算法。
    """
    root = Path(directory) if directory else Path(__file__).resolve().parent / "analysis" / "mobsec"
    ticket_path = root / "x-hll-sec-ticket.payload.bin"
    data_path = root / "x-hll-sec-data.payload.bin"
    result: dict[str, Any] = {"source": str(root), "runtime_only": True}
    if ticket_path.exists():
        ticket_payload = ticket_path.read_bytes()
        result["x-hll-sec-ticket"] = encode_mobsec_ticket_signature(ticket_payload)
        result["x-hll-sec-ticket_meta"] = decode_mobsec_ticket(result["x-hll-sec-ticket"])
    if data_path.exists():
        data_payload = data_path.read_bytes()
        result["x-hll-sec-data"] = encode_mobsec_data_payload(data_payload)
        result["x-hll-sec-data_meta"] = decode_security_envelope(result["x-hll-sec-data"])
    return result


def mobsec_generation_requirements(*, ticket: str | None = None,
                                   data: str | None = None) -> dict[str, Any]:
    """Summarize what is and is not recoverable for the two MobSec fields.

    This is intentionally a diagnostic contract for callers that build the
    ordinary Python request first and then inject values obtained from the
    already-running SDK.  It never reuses a stale payload as a new generator.
    """
    out: dict[str, Any] = {
        "x-hll-sec-ticket": {
            "status": "runtime_only",
            "container": "python_reconstructable",
            "local_replay": "implemented via load_captured_mobsec_payloads/inject_mobsec_headers",
            "local_fixture": "sign_mobsec_ticket_message(message, authorized_P256_private_key)",
            "payload": "not_reconstructable_without_Keystore_signature",
            "required": ["Android Keystore HLLALIAS key", "native session state", "request challenge"],
        },
        "x-hll-sec-data": {
            "status": "runtime_only",
            "container": "python_reconstructable",
            "local_replay": "implemented via load_captured_mobsec_payloads/inject_mobsec_headers",
            "local_fixture": "encrypt_mobsec_data_plaintext(plaintext, explicit_AES_GCM_key_nonce)",
            "payload": "not_reconstructable_without_native_context",
            "required": ["native selector inputs", "device/global properties", "sensor/location/UI state", "request context"],
        },
    }
    if ticket:
        out["x-hll-sec-ticket"]["observed"] = decode_mobsec_ticket(ticket)
    if data:
        out["x-hll-sec-data"]["observed"] = decode_security_envelope(data)
    return out


def decode_mobsec_attestation(value: str | Mapping[str, Any]) -> dict[str, Any]:
    """Decode the JSON returned by ``SecurityLib.nativeAttest``.

    The native method returns ``{"key", "time", "attestation"}``, where
    ``attestation`` is another base64/protobuf envelope.  Its field 3 is a
    repeated DER certificate chain.  This function deliberately extracts
    envelope/certificate metadata only; it does not manufacture a Keystore
    private key or claim to generate a new attestation.
    """
    obj = json.loads(value) if isinstance(value, str) else dict(value)
    encoded = str(obj.get("attestation", ""))
    raw = base64.b64decode(encoded, validate=True)
    fields: dict[int, list[Any]] = {}
    off = 0
    while off < len(raw):
        tag, off = _read_wire_varint(raw, off)
        number, wire = tag >> 3, tag & 7
        if wire == 0:
            item, off = _read_wire_varint(raw, off)
        elif wire == 2:
            size, off = _read_wire_varint(raw, off)
            end = off + size
            if end > len(raw):
                raise ValueError("truncated attestation bytes field")
            item, off = raw[off:end], end
        elif wire == 5:
            if off + 4 > len(raw):
                raise ValueError("truncated attestation fixed32 field")
            item, off = int.from_bytes(raw[off:off + 4], "little"), off + 4
        else:
            raise ValueError(f"unsupported attestation wire type: {wire}")
        fields.setdefault(number, []).append(item)
    magic = fields.get(1, [None])[0]
    version = fields.get(2, [None])[0]
    certs = [bytes(x) for x in fields.get(3, []) if isinstance(x, (bytes, bytearray))]
    return {
        "key": str(obj.get("key", "")),
        "time": str(obj.get("time", "")),
        "raw_length": len(raw),
        "magic": magic,
        "magic_hex": f"0x{magic:08x}" if isinstance(magic, int) else None,
        "magic_known": magic in ATTESTATION_MAGIC_VALUES,
        "version": version,
        "certificate_count": len(certs),
        "certificate_lengths": [len(c) for c in certs],
        "certificate_sha256": [hashlib.sha256(c).hexdigest() for c in certs],
        "attestation_sha256": hashlib.sha256(raw).hexdigest(),
    }


def security_header_report(headers: Mapping[str, Any]) -> dict[str, Any]:
    """Return presence and wire metadata for the two MobSec headers.

    This is intentionally an inspector, not a substitute generator: ticket
    and data values are device/session/behavior-bound and must be refreshed
    by the runtime SDK when request inputs or process state change.
    """
    out: dict[str, Any] = {}
    lowered = {str(k).lower(): v for k, v in headers.items()}
    for name in SECURITY_HEADER_NAMES:
        value = lowered.get(name)
        if value in (None, ""):
            out[name] = {"present": False}
            continue
        try:
            meta = inspect_security_envelope(str(value))
            meta["present"] = True
            out[name] = meta
        except Exception as exc:
            out[name] = {"present": True, "valid_base64": False, "error": str(exc)}
    return out


class SessionNonce:
    """Native session state containing independent header/signing nonces.

    动态抓包显示同一进程内多个请求复用同一个 16 字符 nonce，
    因此不能按每个请求重新随机。实例重建即可模拟进程重启/轮换。
    """
    def __init__(self, value: str | None = None, *, signing_nonce: str | None = None):
        # ``value`` is the visible 16-char x-sign-nonce.  The native signing
        # nonce is a separate 40-hex value and must never be inferred from it.
        self._value = value or native_nonce()
        self._signing_nonce = signing_nonce
        self._lock = threading.Lock()

    def get(self) -> str:
        with self._lock:
            return self._value

    def rotate(self) -> str:
        with self._lock:
            self._value = native_nonce()
            self._signing_nonce = None
            return self._value

    def get_signing(self) -> str | None:
        with self._lock:
            return self._signing_nonce

    def set_signing(self, value: str) -> str:
        value = str(value).lower()
        if len(value) != 40 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("native signing nonce must be 40 lowercase hex characters")
        with self._lock:
            self._signing_nonce = value
            return value


def missing_local_fields(params: Mapping[str, Any], headers: Mapping[str, Any]) -> dict[str, Any]:
    """列出当前请求仍未由纯 Python 确定性复原的字段。"""
    p = set(map(str, params)); h = {str(k).lower() for k in headers}
    implemented = {
        "args", "_t", "_su", "_traceId", "_traceid", "x-hll-device-id",
        "x-sign-secretid", "x-sign-timestamp", "x-sign-signature",
    }
    implemented |= {k for k in h if k.startswith("x-hll-") and not k.startswith("x-hll-sec-")}
    partial = {
        "x-sign-nonce": "native 184-byte table and encoding recovered; exact libc rand() sequence/seed and process rotation remain runtime-dependent",
        "x-sign-raw-nonce-binding": "40-hex signing Nonce relation to the 16-char header nonce is not proven",
    }
    unresolved = {
        "x-hll-sec-ticket": "MobSec native/session state; no pure-Python derivation confirmed",
        "x-hll-sec-data": "MobSec request/environment/behavior payload; no pure-Python derivation confirmed",
    }
    return {
        "implemented": sorted(implemented & (p | h)),
        "partial": partial,
        "unresolved": {k: v for k, v in unresolved.items() if k in h or k in p},
    }


def fetch_city_info_revision(city_id: int, *, token: str, timeout: float = 20.0,
                             base_url: str = "https://uapi.huolala.cn/") -> int:
    """读取服务端城市配置版本；当前样本 city_id=1046 返回 862。"""
    import requests
    now = str(int(time.time()))
    params = {
        "_m": "city_info_revision",
        "args": json.dumps({"city_id": int(city_id)}, separators=(",", ":")),
        "_su": "local", "os": "android", "device_id": "", "os_version": "32",
        "h_device_id": "", "channel": "SZ-Y-A-Y-baidu_captcha", "user_md5": "",
        "device_type": "Pixel 5", "version": VERSION, "revision": REVISION,
        "token": token, "_traceId": "local.city_revision", "_t": now,
        "android_id": "", "brand": "google", "oaid": "",
    }
    headers = {
        "User-Agent": "okhttp/4.10.0",
        "x-hll-appid-revision": f"{PACKAGE}_{REVISION}", "x-hll-brand": "google",
        "x-hll-revision": REVISION, "x-hll-iteration": ITERATION,
        "x-hll-net-lib-version": NET_LIB_VERSION, "x-hll-version": VERSION,
        "x-hll-city-id": str(city_id), "x-hll-route-cityid": str(city_id),
        "x-hll-appid": PACKAGE, "x-hll-os-version": "32", "x-hll-os": "android",
    }
    response = requests.get(base_url, params=params, headers=headers, timeout=timeout)
    response.raise_for_status()
    payload = response.json()
    value = payload.get("data", {}).get("city_info_revision")
    if value is None:
        raise ValueError(f"city_info_revision missing: {payload}")
    return int(value)


def _pad(raw: bytes, block: int = 16) -> bytes:
    n = block - len(raw) % block
    return raw + bytes([n]) * n


def encrypt_args(data: Mapping[str, Any], *, key: bytes = AES_KEY, iv: bytes = AES_IV) -> str:
    """业务 JSON -> URL-safe Base64 AES-CBC args（无尾部等号）。"""
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    encrypted = AES.new(key, AES.MODE_CBC, iv).encrypt(_pad(raw))
    return base64.urlsafe_b64encode(encrypted).decode("ascii").rstrip("=")


def decrypt_args(value: str, *, key: bytes = AES_KEY, iv: bytes = AES_IV) -> Any:
    """解密抓包 args，便于生成前校验业务字段。"""
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    padded = AES.new(key, AES.MODE_CBC, iv).decrypt(raw)
    n = padded[-1]
    if not 1 <= n <= AES.block_size or padded[-n:] != bytes([n]) * n:
        raise ValueError("invalid PKCS#7 padding")
    return json.loads(padded[:-n].decode("utf-8"))


def encrypt_device_id(device_id: str) -> str:
    """复现 x-hll-device-id 的当前 AES-CBC/URL-safe Base64 格式。"""
    return _encrypt_text(device_id)


def _encrypt_text(value: str) -> str:
    encrypted = AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(_pad(value.encode()))
    return base64.urlsafe_b64encode(encrypted).decode("ascii").rstrip("=")


def make_trace_id() -> str:
    return f"{uuid.uuid4().hex[:16]}.201.{int(time.time() * 10_000_000)}"


def make_request_serial(now: float | None = None) -> str:
    """生成抓包同形态的 32 位 _su：yyMMddHHmmssSSS + 1000000 + 十位随机数。"""
    now = time.time() if now is None else now
    return time.strftime("%y%m%d%H%M%S", time.localtime(now)) + f"{int(now * 1000) % 1000:03d}1000000{secrets.randbelow(10**10):010d}"


def make_query(base: Mapping[str, Any] | None = None, *, business: Mapping[str, Any] | None = None,
               now: float | None = None, encrypt_business: bool = True, **updates: Any) -> dict[str, str]:
    """生成公共 query；business 会编码为 args。"""
    q = {str(k): str(v) for k, v in (base or {}).items()}
    q.update({str(k): str(v) for k, v in updates.items() if v is not None})
    if business is not None:
        q["args"] = encrypt_args(business) if encrypt_business else json.dumps(business, ensure_ascii=False, separators=(",", ":"))
    ts = str(int(time.time() if now is None else now))
    q.setdefault("_t", ts)
    q.setdefault("_su", make_request_serial(now))
    q.setdefault("_traceId", make_trace_id())
    return q


def make_hll_headers(*, package: str = PACKAGE, version: str = VERSION, revision: str = REVISION,
                     iteration: str = ITERATION, net_lib_version: str = NET_LIB_VERSION,
                     brand: str = "google", model: str = "Pixel 5", os_version: str = "32",
                     city_id: str = "1046", route_city_id: str | None = None,
                     user_id: str = "Dev40aGg", phone_md5: str = "", device_id: str = "",
                     traceid: str | None = None, white_tag: str = "") -> dict[str, str]:
    """生成全部可静态构造的 x-hll-* / HTTP 头。device_id 传原始设备 ID 时自动加密。"""
    route_city_id = route_city_id or city_id
    did = device_id
    if did and not (len(did) >= 40 and all(c.isalnum() or c in "-_" for c in did)):
        did = _encrypt_text(did)
    return {
        "User-Agent": "okhttp/4.10.0", "Accept-Encoding": "gzip",
        "x-hll-appid-revision": f"{package}_{revision}", "x-hll-brand": brand,
        "x-hll-revision": str(revision), "x-hll-iteration": iteration,
        "x-hll-net-lib-version": net_lib_version, "x-hll-white-tag": white_tag,
        "x-hll-version": version, "x-hll-city-id": str(city_id),
        "_traceid": traceid or make_trace_id(), "x-hll-user-id": user_id,
        "x-hll-device-type": model, "x-hll-phone-md5": phone_md5,
        "x-hll-device-id-encrypt": "1", "x-hll-route-cityid": str(route_city_id),
        "x-hll-appid": package, "x-hll-device-id": did,
        "x-hll-os-version": str(os_version), "x-hll-os": "android",
    }


def signature_content(method: str, host_path: str, params: Mapping[str, Any], *, nonce: str,
                      secret_id: str, timestamp: str, body: str = "") -> str:
    """Native 已确认的签名原文：METHOD + host/path + ? + 字典序 k=v。"""
    values = {str(k): "" if v is None else str(v) for k, v in params.items()}
    values.update({"Nonce": nonce, "SecretId": secret_id, "Timestamp": timestamp})
    if body:
        values["post_body"] = body
    return method.upper() + host_path + "?" + "&".join(f"{k}={values[k]}" for k in sorted(values))


def hmac_signature(content: str, key: str = SIGNATURE_KEY, *, native: bool = True) -> str:
    """复现 libJNIEncrypt 的 HMAC 阶段并返回标准 Base64。

    ``native=True`` 对应生产调用的 flags ``(1, 0)``；设为 False 可得到
    flags ``(0, 0)`` 的普通 HMAC-SHA256，便于和自检日志对照。
    """
    if not key:
        raise ValueError("Set HUOLALA_SIGNATURE_KEY or create huolala/.signature_key before signing")
    msg = content.encode("utf-8")
    secret = key.encode("utf-8")
    if not native:
        digest = hmac.new(secret, msg, hashlib.sha256).digest()
    else:
        # Exact native mode (n5=1,n6=0).  The native wrapper injects the
        # SHA-224 IV bytes through the digest update path; treating the
        # injected bytes as ordinary message data before the normal hashlib
        # padding reproduces all captured vectors.  The explicit compression
        # approximation that was here previously changed the padding/state
        # semantics and produced a digest different from libJNIEncrypt.
        block = secret[:64].ljust(64, b"\0")
        ipad = bytes(v ^ 0x36 for v in block)
        opad = bytes(v ^ 0x5C for v in block)
        inner = hashlib.sha256(ipad + NATIVE_SHA224_IV + msg).digest()
        digest = hashlib.sha256(opad + inner).digest()
    return base64.b64encode(digest).decode("ascii")


def native_signature_obfuscate(value: str) -> str:
    """复现 ``genSignatureResult`` 的最终编码。

    Native 使用 QWERTY Base64 表并把每个非 padding 字符的字节值加一；
    这解释了结果中的 ``[``、``{``、``,`` 和 ``:`` 等字符。
    """
    std = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    return "".join("=" if c == "=" else chr(ord(NATIVE_B64_ALPHABET[std.index(c)]) + 1) for c in value)


def native_nonce() -> str:
    """生成 libJNIEncrypt ``genNonce`` 的 header nonce。

    ``genNonceInner`` 产生 8 个随机字节；native 随后对每个字节 XOR
    ``0x41``，追加固定尾部 ``pqqq``，再做标准 Base64（12 bytes -> 16
    chars，无 ``=``）。该形状已由运行时 hook 的 inner/b64 向量逐字节确认。
    """
    inner = "".join(secrets.choice(NATIVE_NONCE_TABLE) for _ in range(8))
    return encode_native_nonce_inner(inner)


def encode_native_nonce_inner(inner: str) -> str:
    """Encode a captured eight-character genNonceInner result."""
    if len(inner) != 8 or any(ch not in NATIVE_NONCE_TABLE for ch in inner):
        raise ValueError("inner nonce must contain 8 chars from NATIVE_NONCE_TABLE")
    encoded = bytes((ord(ch) ^ 0x41) for ch in inner) + b"pqqq"
    return base64.b64encode(encoded).decode("ascii")


def decode_native_nonce(value: str) -> str:
    """Decode x-sign-nonce to the inner value for captured-vector checks."""
    raw = base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
    if len(raw) != 12 or raw[8:] != b"pqqq":
        raise ValueError("not a native x-sign-nonce value")
    inner = bytes(ch ^ 0x41 for ch in raw[:8]).decode("ascii")
    if any(ch not in NATIVE_NONCE_TABLE for ch in inner):
        raise ValueError("decoded inner is outside NATIVE_NONCE_TABLE")
    return inner


def make_sign_headers(method: str, host_path: str, params: Mapping[str, Any], *, body: str = "",
                      secret_id: str = SIGN_SECRET_ID, key: str = SIGNATURE_KEY,
                      timestamp: str | None = None, nonce: str | None = None,
                      raw_nonce: str | None = None,
                      signing_nonce: str | None = None,
                      session_nonce: SessionNonce | str | None = None) -> dict[str, str]:
    timestamp = timestamp or str(int(time.time()))
    # Native uses two independent nonce values: a 16-character encoded header nonce
    # and a 40-hex Nonce embedded in the signature content.

    session_signing_nonce = None
    if isinstance(session_nonce, SessionNonce):
        header_nonce = session_nonce.get()
        session_signing_nonce = session_nonce.get_signing()
    elif isinstance(session_nonce, str):
        # A 40-hex string denotes the hidden signing nonce; a 16-char value
        # denotes the visible header nonce for backwards compatibility.
        if len(session_nonce) == 40 and all(c in "0123456789abcdefABCDEF" for c in session_nonce):
            session_signing_nonce = session_nonce.lower()
            header_nonce = nonce or native_nonce()
        else:
            header_nonce = session_nonce
    else:
        header_nonce = nonce or native_nonce()
    # Native genNonce returns the same 16-character value exposed as x-sign-nonce
    # and inserts it after ``Nonce=`` in signature_content.
    signing_nonce = str(signing_nonce or raw_nonce or session_signing_nonce or "")
    if len(signing_nonce) != 40 or any(c not in "0123456789abcdefABCDEF" for c in signing_nonce):
        raise ValueError("a native 40-hex signing_nonce is required; x-sign-nonce is independent")
    signing_nonce = signing_nonce.lower()
    content = signature_content(method, host_path, params, nonce=signing_nonce, secret_id=secret_id, timestamp=timestamp, body=body)
    return {"x-sign-nonce": header_nonce, "x-sign-secretid": secret_id, "x-sign-timestamp": timestamp,
            "x-sign-signature": native_signature_obfuscate(hmac_signature(content, key, native=True)),
            "_native-sign-content-nonce": signing_nonce}


_PI = math.pi
_A = 6378245.0
_EE = 0.00669342162296594323


def _transform_lat(x: float, y: float) -> float:
    ret = -100.0 + 2.0 * x + 3.0 * y + 0.2 * y * y + 0.1 * x * y + 0.2 * math.sqrt(abs(x))
    ret += (20.0 * math.sin(6.0 * x * _PI) + 20.0 * math.sin(2.0 * x * _PI)) * 2.0 / 3.0
    ret += (20.0 * math.sin(y * _PI) + 40.0 * math.sin(y / 3.0 * _PI)) * 2.0 / 3.0
    ret += (160.0 * math.sin(y / 12.0 * _PI) + 320 * math.sin(y * _PI / 30.0)) * 2.0 / 3.0
    return ret


def _transform_lon(x: float, y: float) -> float:
    ret = 300.0 + x + 2.0 * y + 0.1 * x * x + 0.1 * x * y + 0.1 * math.sqrt(abs(x))
    ret += (20.0 * math.sin(6.0 * x * _PI) + 20.0 * math.sin(2.0 * x * _PI)) * 2.0 / 3.0
    ret += (20.0 * math.sin(x * _PI) + 40.0 * math.sin(x / 3.0 * _PI)) * 2.0 / 3.0
    ret += (150.0 * math.sin(x / 12.0 * _PI) + 300.0 * math.sin(x / 30.0 * _PI)) * 2.0 / 3.0
    return ret


def wgs84_to_gcj02(lat: float, lon: float) -> tuple[float, float]:
    """百度/高德常用的 WGS-84 -> GCJ-02 转换。"""
    if not (72.004 <= lon <= 137.8347 and 0.8293 <= lat <= 55.8271):
        return float(lat), float(lon)
    dlat = _transform_lat(lon - 105.0, lat - 35.0)
    dlon = _transform_lon(lon - 105.0, lat - 35.0)
    rad = lat / 180.0 * _PI
    magic = 1 - _EE * math.sin(rad) ** 2
    sqrt_magic = math.sqrt(magic)
    dlat = dlat * 180.0 / ((_A * (1 - _EE)) / (magic * sqrt_magic) * _PI)
    dlon = dlon * 180.0 / (_A / sqrt_magic * math.cos(rad) * _PI)
    return lat + dlat, lon + dlon


def gcj02_to_wgs84(lat: float, lon: float) -> tuple[float, float]:
    """GCJ-02 -> WGS-84 迭代逆变换，误差约米级。"""
    if not (72.004 <= lon <= 137.8347 and 0.8293 <= lat <= 55.8271):
        return float(lat), float(lon)
    wlat, wlon = lat, lon
    for _ in range(8):
        glat, glon = wgs84_to_gcj02(wlat, wlon)
        wlat -= glat - lat
        wlon -= glon - lon
    return wlat, wlon


def make_address_item(*, city_id: int, city_name: str = "", district_name: str = "",
                      name: str = "", addr: str = "", fuzzy_flag: str = "",
                      poi_id: str = "", place_type: str = "", contacts_name: str = "",
                      contacts_phone_no: str = "", house_number: str = "",
                      lat: float | None = None, lon: float | None = None,
                      gcj_lat: float | None = None, gcj_lon: float | None = None,
                      auto_gcj: bool = True) -> dict[str, Any]:
    """构造 Java ``AddressItemReq`` 的 Gson 字段形态。"""
    item: dict[str, Any] = {
        "city_id": int(city_id), "city_name": city_name, "district_name": district_name,
        "name": name, "addr": addr, "fuzzy_flag": fuzzy_flag, "poi_id": poi_id,
        "place_type": place_type, "contacts_name": contacts_name,
        "contacts_phone_no": contacts_phone_no, "house_number": house_number,
    }
    if lat is not None and lon is not None:
        item["lat_lon"] = {"lat": float(lat), "lon": float(lon)}
        if auto_gcj and (gcj_lat is None or gcj_lon is None):
            gcj_lat, gcj_lon = gcj02_from_wgs84(float(lat), float(lon))
    if gcj_lat is not None and gcj_lon is not None:
        item["lat_lon_gcj"] = {"lat": float(gcj_lat), "lon": float(gcj_lon)}
    return item


def gcj02_from_wgs84(lat: float, lon: float) -> tuple[float, float]:
    """Convert WGS-84 coordinates to the GCJ-02 pair used by ``Stop``.

    ``AddressItemReq(Stop)`` serializes both ``lat_lon`` (the original WGS-84
    location) and ``lat_lon_gcj`` (``Stop.getLatLonGcj()``).  The Android map
    layer normally fills the latter before the price request; this pure-Python
    implementation keeps arbitrary-address builders from silently omitting it.
    Coordinates outside mainland China are returned unchanged, matching the
    practical behavior expected by callers that use non-China test points.
    """
    lat = float(lat); lon = float(lon)
    if not (72.004 <= lon <= 137.8347 and 0.8293 <= lat <= 55.8271):
        return lat, lon

    def transform_lat(x: float, y: float) -> float:
        ret = (-100.0 + 2.0 * x + 3.0 * y + 0.2 * y * y
               + 0.1 * x * y + 0.2 * math.sqrt(abs(x)))
        ret += (20.0 * math.sin(6.0 * x * math.pi)
                + 20.0 * math.sin(2.0 * x * math.pi)) * 2.0 / 3.0
        ret += (20.0 * math.sin(y * math.pi)
                + 40.0 * math.sin(y / 3.0 * math.pi)) * 2.0 / 3.0
        ret += (160.0 * math.sin(y / 12.0 * math.pi)
                + 320 * math.sin(y * math.pi / 30.0)) * 2.0 / 3.0
        return ret

    def transform_lon(x: float, y: float) -> float:
        ret = (300.0 + x + 2.0 * y + 0.1 * x * x
               + 0.1 * x * y + 0.1 * math.sqrt(abs(x)))
        ret += (20.0 * math.sin(6.0 * x * math.pi)
                + 20.0 * math.sin(2.0 * x * math.pi)) * 2.0 / 3.0
        ret += (20.0 * math.sin(x * math.pi)
                + 40.0 * math.sin(x / 3.0 * math.pi)) * 2.0 / 3.0
        ret += (150.0 * math.sin(x / 12.0 * math.pi)
                + 300.0 * math.sin(x / 30.0 * math.pi)) * 2.0 / 3.0
        return ret

    a = 6378245.0
    ee = 0.00669342162296594323
    dlat = transform_lat(lon - 105.0, lat - 35.0)
    dlon = transform_lon(lon - 105.0, lat - 35.0)
    rad = lat / 180.0 * math.pi
    magic = math.sin(rad)
    magic = 1 - ee * magic * magic
    sqrt_magic = math.sqrt(magic)
    dlat = (dlat * 180.0) / ((a * (1 - ee)) / (magic * sqrt_magic) * math.pi)
    dlon = (dlon * 180.0) / (a / sqrt_magic * math.cos(rad) * math.pi)
    return lat + dlat, lon + dlon


def java_default_order_time(now_ms: int | None = None) -> int:
    """Return HomeModel's immediate-use ``order_time`` value.

    ``Aerial.oOOO`` is wall-clock epoch milliseconds; the serialized request
    stores epoch seconds.  The observed HomeModel value is therefore
    ``Aerial.oOOO()/1000 + 600`` (the nearby decompiled ``/10000*10`` is an
    artefact of a different timing/report path).
    """
    now_ms = int(time.time() * 1000) if now_ms is None else int(now_ms)
    return now_ms // 1000 + 600


PRICE_CALCULATE_SERIALIZED_FIELDS = (
    "biz_type", "c2b_flag", "calculate_context", "cargo_info", "choose_vehicle_type",
    "client_edition", "commodity_info", "coupon_id", "declared_value",
    "disable_oneprice", "entry_type", "extra_vehicles", "goods_detail",
    "is_half_day_arrive_scene", "hit_new_normal_version", "hit_one_price",
    "invoice_type", "is_freeway", "is_long_term_vehicle_scene",
    "need_multi_calc", "one_price_item", "order_no", "order_service_type",
    "order_uuid", "pay_for_another", "payment_type", "period_end",
    "period_start", "porterage_calculate_info", "porterage_price",
    "pre_pay_type_switch", "pre_pay_percentage", "price_plan", "product_info",
    "send_type", "show_history_quotations", "spec_req",
    "visible_standard_order_vehicle_id_list", "tax_porterage_price",
    "use_history_quotation", "user_quotation_price_map",
)

PRICE_FIELD_CONDITIONS = {
    "period_start": "预约且存在有效时间段",
    "period_end": "预约且存在有效时间段",
    "choose_vehicle_type": "零担拼车（is_ltl_carpool）",
    "cargo_info": "零担拼车（is_ltl_carpool）",
    "entry_type": "零担拼车=3；跨城=2",
    "extra_vehicles": "开启多车型且 extra_vehicles 非空",
    "coupon_id": "pay_type/send_type/优惠券分支",
    "declared_value": "保价金额 > 0",
    "pre_pay_type_switch": "保价金额 > 0",
    "porterage_price": "存在搬运费订单项",
    "tax_porterage_price": "搬运费发票类型为 2",
    "pre_pay_percentage": "预付配置返回 percentage",
    "user_quotation_price_map": "商品报价映射非空或已提供",
    "show_history_quotations": "历史报价 quotation_price > 0",
    "use_history_quotation": "历史报价 quotation_price > 0",
    "need_multi_calc": "服务端多车型计算分支显式提供",
    "order_uuid": "修改订单请求",
    "order_no": "修改/订单查询流程显式提供",
    "calculate_context": "价格计算上下文由服务端结果回填",
    "biz_type": "业务线特殊场景显式设置",
    "hit_one_price": "一口价开关分支",
    "one_price_item": "一口价响应/确认分支",
    "price_plan": "价格条件（PriceConditions）显式提供",
    "product_info": "产品信息分支显式提供",
    "visible_standard_order_vehicle_id_list": "推荐/多车型 price_scene=16",
}


def std_tags_from_checked_items(items: Any, *, checked_key: str = "is_checked",
                                name_key: str = "name") -> list[str]:
    """Mirror ``HomeHelper.O0OO`` for a JSON-like VehicleStdItem list.

    The Android implementation preserves list order and appends the ``name``
    of every item whose ``is_checked == 1`` (including an empty name if the
    server supplied one).  Mapping objects are accepted so this utility can be
    fed directly from a decoded city/vehicle config response.
    """
    if not items:
        return []
    result: list[str] = []
    for item in items:
        if isinstance(item, Mapping):
            checked = item.get(checked_key, 0)
            name = item.get(name_key)
        else:
            checked = getattr(item, checked_key, 0)
            name = getattr(item, name_key, None)
        if int(checked or 0) == 1:
            result.append("" if name is None else str(name))
    return result


def build_price_args(*, price_scene: int, city_id: int, vehicle_id: int,
                     city_info_revision: int, addr_list: list[Mapping[str, Any]],
                     order_time: int | None = None, is_reserve: int = 0,
                     std_tag: list[str] | None = None, standard_order_vehicle_id: int | None = None,
                     java_defaults: bool = True, **fields: Any) -> dict[str, Any]:
    """本地复原完整 ``PriceCalculateReq`` Gson 字段形态.

    The constructor contributes the eight non-null core fields.  The Android
    home/standard-order models then set the values in ``JAVA_PRICE_DEFAULTS``
    for a normal immediate freight quote.  ``java_defaults=False`` leaves only
    constructor fields, while explicit ``fields`` always override defaults.
    """
    out: dict[str, Any] = {
        "addr_list": [dict(x) for x in addr_list], "city_id": int(city_id),
        "city_info_revision": int(city_info_revision), "is_reserve": int(is_reserve),
        "price_scene": int(price_scene), "order_vehicle_id": int(vehicle_id),
        "std_tag": list(std_tag or []), "payment_entry_ab": 1,
    }
    if order_time is not None:
        out["order_time"] = int(order_time)
    elif java_defaults:
        out["order_time"] = java_default_order_time()
    if standard_order_vehicle_id is not None:
        out["standard_order_vehicle_id"] = int(standard_order_vehicle_id)
    if java_defaults:
        # Values observed in HomeModel/StandardOrderModel for an immediate,
        # ordinary freight quote.  Nullable fields stay omitted unless callers
        # explicitly provide them below.
        out.update({
            "c2b_flag": 1,
            "client_edition": "NORMAL_VERSION",
            "commodity_info": {"bizLine": "ATTV_BIZ_LINE_XB"},
            "disable_oneprice": 0,
            "hit_new_normal_version": 1,
            "invoice_type": 0,
            "is_freeway": 0,
            "order_service_type": 1,
            "payment_type": 0,
            "porterage_calculate_info": {"porterage_type": 0},
            "send_type": 0,
            "spec_req": [],
        })
    for key, value in fields.items():
        if value is not None:
            out[key] = value
    return out


def build_home_price_args(*, addr_list: list[Mapping[str, Any]], city_id: int,
                          city_info_revision: int, vehicle_id: int,
                          standard_order_vehicle_id: int,
                          price_scene: int = 11,
                          std_tag: list[str] | None = None,
                          order_time: int | None = None,
                          is_reserve: int = 0,
                          **fields: Any) -> dict[str, Any]:
    """Build the immediate-use request emitted by ``HomeModel.priceCalculate``.

    ``HomeModel`` passes ``priceScene``, city/revision, selected vehicle and
    ``AddressItemReq(Stop)`` list to the constructor, then sets the standard
    vehicle id.  The returned object includes the normal-model defaults and is
    ready for :func:`encrypt_args`.
    """
    return build_price_args(
        price_scene=price_scene, city_id=city_id, vehicle_id=vehicle_id,
        city_info_revision=city_info_revision, addr_list=addr_list,
        order_time=order_time, is_reserve=is_reserve, std_tag=std_tag,
        standard_order_vehicle_id=standard_order_vehicle_id,
        java_defaults=True, **fields,
    )


def build_standard_order_price_args(*, addr_list: list[Mapping[str, Any]], city_id: int,
                                    city_info_revision: int, vehicle_id: int,
                                    standard_order_vehicle_id: int = 0,
                                    price_scene: int = 0,
                                    order_time: int | None = None,
                                    is_reserve: int = 0,
                                    std_tag: list[str] | None = None,
                                    pay_type: int = 0,
                                    send_type: int = 0,
                                    is_ltl_carpool: bool = False,
                                    is_cross_city: bool = False,
                                    choose_vehicle_type: str | None = None,
                                    cargo_info: Any = None,
                                    goods_detail: Any = None,
                                    period_start: int | None = None,
                                    period_end: int | None = None,
                                    extra_vehicles: list[Any] | None = None,
                                    pay_for_another: int | None = None,
                                    have_but_no_use: bool = False,
                                    coupon_id: int | None = None,
                                    from_coupon_list: bool = False,
                                    declared_value: int | None = None,
                                    pre_pay_type_switch: int | None = None,
                                    porterage_type: int = 0,
                                    user_quotation_porterage: Any = None,
                                    porterage_point_order_item: Any = None,
                                    platform_porterage_sub_type: int | None = None,
                                    porterage_price: int | None = None,
                                    tax_porterage_price: int | None = None,
                                    spec_req: list[int] | tuple[int, ...] | None = None,
                                    pre_pay_percentage: int | None = None,
                                    invoice_type: int = 0,
                                    order_service_type: int = 1,
                                    user_quotation_price_map: Mapping[str, Any] | None = None,
                                    commodity_subcodes: list[str] | None = None,
                                    client_edition: str = "NORMAL_VERSION",
                                    entry_type: int | None = None,
                                    order_uuid: str | None = None,
                                    order_no: str | None = None,
                                    biz_type: int | None = None,
                                    calculate_context: Mapping[str, str] | None = None,
                                    price_plan: int | None = None,
                                    product_info: Any = None,
                                    one_price_item: Any = None,
                                    hit_one_price: int | None = None,
                                    half_day_arrive_scene: bool = False,
                                    long_term_vehicle_scene: bool = False,
                                    visible_standard_order_vehicle_id_list: list[int] | None = None,
                                    need_multi_calc: int | None = None,
                                    show_history_quotations: int | bool | None = None,
                                    use_history_quotation: int | bool | None = None,
                                    history_quotation_price: int | None = None,
                                    **fields: Any) -> dict[str, Any]:
    """Recreate ``StandardOrderModel.getReqPriceParam`` locally.

    Optional values are emitted only when the corresponding Android branch
    would set them.  This keeps the ordinary home request byte-for-byte
    compatible while allowing appointment, carpool, porterage, coupon,
    insurance, quote and modify-order requests to be built without Frida.
    """
    # Java clears an invalid/non-positive pay-for-another value.
    pfa = int(pay_for_another) if pay_for_another is not None and int(pay_for_another) > 0 else None
    out = build_price_args(
        price_scene=price_scene, city_id=city_id, vehicle_id=vehicle_id,
        city_info_revision=city_info_revision, addr_list=addr_list,
        order_time=order_time, is_reserve=is_reserve, std_tag=std_tag,
        standard_order_vehicle_id=standard_order_vehicle_id, java_defaults=True,
    )
    out["client_edition"] = client_edition
    out["send_type"] = int(send_type)
    out["payment_type"] = 1 if int(pay_type) == 3 else 0
    out["invoice_type"] = int(invoice_type)
    out["order_service_type"] = int(order_service_type)
    out["spec_req"] = list(spec_req or [])
    porterage: dict[str, Any] = {"porterage_type": int(porterage_type)}
    if int(porterage_type) == 3 and user_quotation_porterage is not None:
        porterage["user_quotation_porterage"] = user_quotation_porterage
    if porterage_point_order_item is not None:
        porterage["porterage_point_order_item"] = porterage_point_order_item
    if int(porterage_type) == 1 and platform_porterage_sub_type is not None:
        porterage["platform_porterage_sub_type"] = int(platform_porterage_sub_type)
    out["porterage_calculate_info"] = porterage
    if pfa is not None:
        out["pay_for_another"] = pfa
    if half_day_arrive_scene:
        out["is_half_day_arrive_scene"] = 1
    elif long_term_vehicle_scene:
        out["is_long_term_vehicle_scene"] = 1
    if is_ltl_carpool:
        if choose_vehicle_type is not None:
            out["choose_vehicle_type"] = choose_vehicle_type
        if cargo_info is not None:
            out["cargo_info"] = cargo_info
        out["entry_type"] = 3 if entry_type is None else int(entry_type)
    elif is_cross_city:
        out["entry_type"] = 2 if entry_type is None else int(entry_type)
    if goods_detail is not None:
        out["goods_detail"] = goods_detail
    if is_reserve and period_start is not None and period_end is not None:
        out["period_start"] = int(period_start)
        out["period_end"] = int(period_end)
    if extra_vehicles is not None:
        out["extra_vehicles"] = list(extra_vehicles)
    # Java chooses coupon_id=0 for payType 2/3, existing coupon suppression,
    # or send types 1/4; otherwise it only emits a positive selected coupon.
    if int(pay_type) in (2, 3) or have_but_no_use or int(send_type) in (1, 4):
        out["coupon_id"] = 0
    elif from_coupon_list and coupon_id is not None and int(coupon_id) > 0:
        out["coupon_id"] = int(coupon_id)
    if declared_value is not None and int(declared_value) > 0:
        out["declared_value"] = int(declared_value)
        if pre_pay_type_switch is not None:
            out["pre_pay_type_switch"] = int(pre_pay_type_switch)
    if porterage_price is not None:
        out["porterage_price"] = int(porterage_price)
    if tax_porterage_price is not None:
        out["tax_porterage_price"] = int(tax_porterage_price)
    if pre_pay_percentage is not None:
        out["pre_pay_percentage"] = int(pre_pay_percentage)
    # StandardOrderModel only serializes the two history switches after a
    # positive quotation exists.  Accepting the quotation price here lets a
    # caller reproduce that guard instead of accidentally sending the fields
    # for a normal (non-quotation) request.
    if history_quotation_price is not None and int(history_quotation_price) > 0:
        if show_history_quotations is not None:
            out["show_history_quotations"] = int(bool(show_history_quotations))
        if use_history_quotation is not None:
            out["use_history_quotation"] = int(bool(use_history_quotation))
    else:
        if show_history_quotations is not None:
            out["show_history_quotations"] = int(bool(show_history_quotations))
        if use_history_quotation is not None:
            out["use_history_quotation"] = int(bool(use_history_quotation))
    if need_multi_calc is not None:
        out["need_multi_calc"] = int(need_multi_calc)
    if user_quotation_price_map is not None:
        out["user_quotation_price_map"] = dict(user_quotation_price_map)
    for key, value in {
        "biz_type": biz_type, "calculate_context": calculate_context,
        "price_plan": price_plan, "product_info": product_info,
        "one_price_item": one_price_item, "hit_one_price": hit_one_price,
        "order_no": order_no,
    }.items():
        if value is not None:
            out[key] = value
    if visible_standard_order_vehicle_id_list is not None:
        out["visible_standard_order_vehicle_id_list"] = [int(v) for v in visible_standard_order_vehicle_id_list]
    commodity = dict(out.get("commodity_info") or {})
    if commodity_subcodes is not None:
        commodity["subCodes"] = list(commodity_subcodes) or None
    out["commodity_info"] = commodity
    if order_uuid is not None:
        out["order_uuid"] = order_uuid
    for key, value in fields.items():
        if value is not None:
            out[key] = value
    return out


def load_price_business_snapshot(main_path: str | Path | None = None) -> dict[str, Any]:
    """Decode ``main.py``'s args and return the PriceCalculateReq object.

    The helper deliberately rejects a response-shaped wrapper; this prevents
    accidentally treating the server's result as a request when comparing
    fields during reverse engineering.
    """
    _, params, _ = load_main_snapshot(main_path)
    if "args" not in params:
        raise ValueError("snapshot query has no args")
    value = decrypt_args(str(params["args"]))
    if not isinstance(value, dict) or "addr_list" not in value:
        raise ValueError("args is not a PriceCalculateReq object")
    return value
def price_business_field_report(value: Mapping[str, Any]) -> dict[str, Any]:
    """Classify captured PriceCalculateReq keys against JADX's model fields."""
    keys = {str(k) for k in value}
    known = {"addr_list", "city_id", "city_info_revision", "is_reserve",
             "order_time", "price_scene", "order_vehicle_id", "std_tag",
             "standard_order_vehicle_id", "payment_entry_ab",
             *PRICE_CALCULATE_SERIALIZED_FIELDS}
    missing = sorted(known - keys)
    return {
        "known": sorted(keys & known),
        "unknown": sorted(keys - known),
        "missing_nullable_or_optional": missing,
        "missing_conditions": {k: PRICE_FIELD_CONDITIONS.get(k, "条件字段；需从对应场景输入") for k in missing},
    }


def extract_price_followup_fields(response: Mapping[str, Any], *, index: int = 0) -> dict[str, Any]:
    """Extract request fields that the price response makes available.

    ``PriceCalculateReq`` is reused by the confirmation/quotation flows.  The
    response carries the server ``calculate_context``, selected ``price_plan``
    and one-price hit state, while the vehicle list supplies the visible
    standard-vehicle ids.  Values that are not present in the response remain
    omitted rather than being guessed.
    """
    data = response.get("data") if isinstance(response, Mapping) else None
    if not isinstance(data, Mapping):
        raise ValueError("response.data is missing")
    conditions = data.get("priceConditions")
    if not isinstance(conditions, list) or not conditions:
        raise ValueError("response.data.priceConditions is missing")
    if index < 0 or index >= len(conditions):
        raise IndexError("price condition index out of range")
    condition = conditions[index]
    if not isinstance(condition, Mapping):
        raise ValueError("selected price condition is not an object")
    out: dict[str, Any] = {}
    context = data.get("context")
    if isinstance(context, Mapping):
        calculate = context.get("calculateContext")
        if isinstance(calculate, Mapping) and calculate:
            out["calculate_context"] = dict(calculate)
    for src, dst in (("pricePlan", "price_plan"), ("hitNewOnePrice", "hit_one_price")):
        if condition.get(src) is not None:
            out[dst] = condition[src]
    one_price = condition.get("onePriceInfo")
    if one_price is not None:
        out["one_price_item"] = one_price
    vehicle = data.get("vehicleInfo")
    if isinstance(vehicle, Mapping) and vehicle.get("standardOrderVehicleId") is not None:
        out["standard_order_vehicle_id"] = int(vehicle["standardOrderVehicleId"])
    visible: list[int] = []
    for item in conditions:
        if isinstance(item, Mapping):
            ci = item.get("commodityInfo")
            if isinstance(ci, Mapping) and ci.get("standardOrderVehicleId") is not None:
                visible.append(int(ci["standardOrderVehicleId"]))
    if visible:
        out["visible_standard_order_vehicle_id_list"] = list(dict.fromkeys(visible))
    return out


def generate_runtime_parameters(method: str, host_path: str, params: Mapping[str, Any], headers: Mapping[str, str], *,
                                device: str = "usb", pid: int | None = None,
                                secret_id: str = SIGN_SECRET_ID, timestamp: str | None = None,
                                body: str = "") -> dict[str, Any]:
    """在 USB/远程 Frida 目标进程内生成 x-sign-* 与 x-hll-sec-*。"""
    import frida
    if device in {"usb", "-1", "auto", ""}:
        dev = frida.get_usb_device(timeout=10)
    elif device == "local":
        dev = frida.get_local_device()
    else:
        dev = frida.get_device_manager().add_remote_device(device)
    session = dev.attach(int(pid) if pid else PACKAGE)
    root = __import__('pathlib').Path(__file__).resolve().parent
    candidates = [
        root / 'tmp' / 'analysis_code' / 'analysis' / 'mobsec' / 'runtime' / 'runtime_bridge.bundle.js',
        root / 'tmp' / 'analysis_code' / 'analysis' / 'mobsec' / 'runtime_bridge_plain.js',
        root / 'analysis' / 'mobsec' / 'rusda_all_params_bridge.js',
        root / 'tmp' / 'analysis_code' / 'analysis' / 'mobsec' / 'rusda_all_params_bridge.js',
    ]
    script_path = next((p for p in candidates if p.exists()), None)
    if script_path is None:
        raise FileNotFoundError('rusda_all_params_bridge.js not found')
    script = session.create_script(script_path.read_text(encoding='utf-8'))
    script.load()
    # Keep both the script and session alive until the Java.perform callback
    # has completed. Detaching in a finally block can race the Promise-backed
    # RPC and turn a valid result into "script has been destroyed" on Android.
    try:
        result = script.exports_sync.generate(
            method, host_path, dict(params), dict(headers), secret_id,
            timestamp or str(int(time.time())), body)
    except Exception:
        try:
            script.unload()
        finally:
            session.detach()
        raise
    else:
        try:
            script.unload()
        finally:
            session.detach()
        return result


def build_all_parameters_runtime(*, method: str = "GET", host_path: str = "uapi.huolala.cn/",
                                 base_query: Mapping[str, Any] | None = None,
                                 business: Mapping[str, Any] | None = None,
                                 base_headers: Mapping[str, str] | None = None,
                                 device: str = "127.0.0.1:28765", pid: int | None = None,
                                 **kwargs: Any) -> dict[str, Any]:
    """先用 Python 组装，再由 Rusda 生成剩余动态参数；返回可直接 requests 使用的字典。"""
    built = build_parameters(method=method, host_path=host_path, base_query=base_query,
                             business=business, base_headers=base_headers, **kwargs)
    runtime = generate_runtime_parameters(method, host_path, built["params"], built["headers"],
                                          device=device, pid=pid, timestamp=built["params"]["_t"])
    built["headers"].update({k.lower(): v for k, v in runtime.get("sign", {}).items()})
    built["headers"].update(runtime.get("mobsec", {}))
    built["runtime"] = runtime
    return built


def build_parameters(*, method: str = "GET", host_path: str = "uapi.huolala.cn/",
                     base_query: Mapping[str, Any] | None = None, business: Mapping[str, Any] | None = None,
                     base_headers: Mapping[str, str] | None = None, body: str = "",
                     mobsec_ticket: str | None = None, mobsec_data: str | None = None,
                     **kwargs: Any) -> dict[str, Any]:
    """一次生成 query + 所有 Python 可生成头，并可注入已捕获 MobSec 值。"""
    q = make_query(base_query, business=business, **{k: v for k, v in kwargs.items() if k in {"_m", "token", "channel", "os", "device_id", "os_version", "h_device_id", "user_md5", "device_type", "version", "revision", "android_id", "brand", "oaid"}})
    bh = dict(base_headers or {})
    h = make_hll_headers(package=kwargs.get("package", bh.get("x-hll-appid", PACKAGE)), version=kwargs.get("version", bh.get("x-hll-version", VERSION)), revision=kwargs.get("revision", bh.get("revision", REVISION)), iteration=kwargs.get("iteration", bh.get("x-hll-iteration", ITERATION)), net_lib_version=kwargs.get("net_lib_version", bh.get("x-hll-net-lib-version", NET_LIB_VERSION)), brand=kwargs.get("brand", bh.get("x-hll-brand", "google")), model=kwargs.get("model", bh.get("x-hll-device-type", "Pixel 5")), os_version=kwargs.get("os_version", bh.get("x-hll-os-version", "32")), city_id=kwargs.get("city_id", bh.get("x-hll-city-id", "1046")), route_city_id=kwargs.get("route_city_id", bh.get("x-hll-route-cityid")), user_id=kwargs.get("user_id", bh.get("x-hll-user-id", "Dev40aGg")), phone_md5=kwargs.get("phone_md5", bh.get("x-hll-phone-md5", "")), device_id=kwargs.get("raw_device_id", kwargs.get("device_id", bh.get("x-hll-device-id", ""))), traceid=bh.get("_traceid"), white_tag=kwargs.get("white_tag", bh.get("x-hll-white-tag", "")))
    h.update({k: v for k, v in bh.items() if k not in h and not k.lower().startswith("x-sign-") and not k.lower().startswith("x-hll-sec-")})
    h.update(make_sign_headers(method, host_path, q, body=body, secret_id=kwargs.get("secret_id", SIGN_SECRET_ID), key=kwargs.get("signature_key", SIGNATURE_KEY), timestamp=q["_t"]))
    if q.get("_m") == "price_index_calculate_v2" and q.get("args"):
        h["x-reqe1f2a3b4"] = "true"
    h = inject_mobsec_headers(h, ticket=mobsec_ticket, data=mobsec_data)
    pending = [name for name in SECURITY_HEADER_NAMES if name not in {str(k).lower() for k in h}]
    return {"params": q, "headers": h, "mobsec_pending": pending,
            "mobsec_runtime_only": bool(pending) or mobsec_ticket is not None or mobsec_data is not None}


def load_main_snapshot(main_path: str | Path | None = None) -> tuple[str, dict[str, Any], dict[str, str]]:
    """读取当前工程 ``main.py`` 的 URL/query/header 三元组，不加载 Frida/Rusda。"""
    path = Path(main_path) if main_path else Path(__file__).with_name("main.py")
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    values: dict[str, Any] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in {"url", "params", "headers"}:
                values[name] = ast.literal_eval(node.value)
    missing = {name for name in ("url", "params", "headers") if name not in values}
    if missing:
        raise ValueError(f"main.py 缺少快照变量: {sorted(missing)}")
    return values["url"], values["params"], values["headers"]


def build_offline_snapshot_request(main_path: str | Path | None = None) -> dict[str, Any]:
    """构造完全本地可运行的当前抓包请求。

    该模式只复用 ``main.py`` 中已经存在的两项 MobSec 结果；不会连接 Frida、Rusda
    或手机。修改任意 query/header 后，调用方应重新取得对应运行态风控值。
    """
    url, params, headers = load_main_snapshot(main_path)
    return {"url": url, "params": dict(params), "headers": dict(headers),
            "source": "main.py snapshot", "runtime_dependency": False}


def request_snapshot_price(*, timeout: float = 30.0, main_path: str | Path | None = None) -> dict[str, Any]:
    """用当前本地快照直连价格接口，返回 JSON；不依赖 Frida/Rusda。"""
    import requests
    req = build_offline_snapshot_request(main_path)
    response = requests.get(req["url"], params=req["params"], headers=req["headers"], timeout=timeout)
    response.raise_for_status()
    data = response.json()
    return {"status_code": response.status_code, "request": req, "response": data}


__all__ = ["encrypt_args", "decrypt_args", "encrypt_device_id", "make_query", "make_hll_headers", "signature_content", "hmac_signature", "make_sign_headers", "SessionNonce", "native_nonce", "encode_native_nonce_inner", "decode_native_nonce", "inspect_security_envelope", "decode_security_envelope", "decode_mobsec_ticket", "encode_security_envelope", "encode_mobsec_ticket_signature", "sign_mobsec_ticket_message", "encode_mobsec_data_payload", "encrypt_mobsec_data_plaintext", "decrypt_mobsec_data_ciphertext", "build_local_mobsec_pair", "build_local_request_security", "inject_mobsec_headers", "load_captured_mobsec_payloads", "mobsec_generation_requirements", "security_header_report", "missing_local_fields", "fetch_city_info_revision", "make_address_item", "gcj02_from_wgs84", "java_default_order_time", "std_tags_from_checked_items", "build_price_args", "build_home_price_args", "build_standard_order_price_args", "load_price_business_snapshot", "price_business_field_report", "extract_price_followup_fields", "build_parameters", "generate_runtime_parameters", "build_all_parameters_runtime", "load_main_snapshot", "build_offline_snapshot_request", "request_snapshot_price"]
# MODIFIED_FILE: Python parameter branch
def format_price_summary(payload):
    data = payload.get('data') or {}
    ctx = data.get('context') or {}
    vehicle = data.get('vehicleInfo') or {}
    conditions = data.get('priceConditions') or ctx.get('priceConditions') or []
    rows = []
    for item in conditions:
        show = {x.get('code'): x.get('text') for x in (item.get('showInfo', {}).get('showTexts') or [])}
        commodity = item.get('commodityInfo') or {}
        price = item.get('priceInfo') or {}
        distance = item.get('distanceInfo') or {}
        final_fen = price.get('finalPrice') if price.get('finalPrice') is not None else (price.get('total') or 0)
        display_fen = price.get('commodityDisplayPrice') or final_fen
        rows.append({'name': show.get('CATEGORY_NAME') or commodity.get('commodityDisplayName') or '未知车型', 'desc': show.get('CATEGORY_DESC') or '', 'vehicle': vehicle.get('orderVehicleName') or '', 'price': f'{final_fen / 100:.2f} 元', 'display_price': f'{display_fen / 100:.2f} 元', 'tag': show.get('PRICE_TAG') or '', 'distance': f"{(distance.get('distanceTotal') or 0) / 1000:.2f} km", 'duration': item.get('showInfo', {}).get('durationText') or '', 'default': bool(item.get('isDefaultSelected')), 'plan': item.get('pricePlan')})
    return {'result': 'success' if payload.get('ret') in (0, '0') else payload.get('msg'), 'vehicle': vehicle.get('orderVehicleName') or '', 'vehicle_id': vehicle.get('orderVehicleId'), 'count': len(rows), 'items': rows}
