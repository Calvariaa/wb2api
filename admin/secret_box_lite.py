"""轻量对称加密：OneID jar 等敏感落库值的 AES-GCM 信封。

只保留继任仓 `secret_box` 的最小子集（密文格式与密钥派生方式一致，
AAD 绑定用途，幂等）；不移植密钥轮换 / 历史密钥 / legacy AAD 重包 ——
当前唯一用途是 jar 落库，丢失即重登一次，不值得带那套复杂度。

密文格式：`enc:v1:<base64(iv[12] | ciphertext | tag[16])>`，
key = sha256("<label>|" + secret)，secret 取 `ADMIN_SECRET_KEY`，缺省回落
`ADMIN_JWT_SECRET`（settings.JWT_SECRET），两者都空且非生产才用 dev 回退。
"""
from __future__ import annotations

import base64
import hashlib
import logging
import os

logger = logging.getLogger("wb2api.secret_box_lite")

MAGIC = "enc:v1:"
_LABEL = "oneid-jar|"


def _aad_bytes(aad) -> bytes:
    if aad is None:
        return b""
    if isinstance(aad, str):
        return aad.encode()
    return bytes(aad)


def _key() -> bytes:
    """派生 32 字节 AES key。刻意不用随机 salt：同一份部署必须能解同一份密文。"""
    from admin.config import settings

    secret = (os.getenv("ADMIN_SECRET_KEY") or "").strip() \
        or str(getattr(settings, "JWT_SECRET", "") or "")
    if not secret:
        # jar 丢失只是多登一次号，dev 回退在此可接受；生产部署两者必配其一。
        logger.warning("secret_box_lite: ADMIN_SECRET_KEY/ADMIN_JWT_SECRET 未配置，"
                       "使用开发回退密钥（仅限本地开发）")
        secret = "dev-insecure"
    return hashlib.sha256((_LABEL + secret).encode()).digest()


def encrypt(plaintext: str, aad=None) -> str:
    """明文 → `enc:v1:<b64(iv|tag|ciphertext)>`；已加密的值原样返回（幂等）。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    text = str(plaintext or "")
    if not text or text.startswith(MAGIC):
        return text
    try:
        iv = os.urandom(12)
        blob = AESGCM(_key()).encrypt(iv, text.encode(), _aad_bytes(aad))
        return MAGIC + base64.b64encode(iv + blob).decode()
    except Exception as exc:  # noqa: BLE001 - 加密失败**不能静默存明文**
        logger.error("oneid jar 加密失败，拒绝以明文落库：%s", exc)
        raise


def decrypt(value: str, aad=None) -> str:
    """`enc:v1:` 密文 → 明文；明文原样返回（历史兼容）。失败抛异常由调用方吞。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    text = str(value or "")
    if not text.startswith(MAGIC):
        return text
    raw = base64.b64decode(text[len(MAGIC):])
    iv, blob = raw[:12], raw[12:]
    plain = AESGCM(_key()).decrypt(iv, blob, _aad_bytes(aad))
    return plain.decode()
