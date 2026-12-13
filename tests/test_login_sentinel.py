"""个人版哨兵令牌刷新（2026-12-13 现场：SMS 登录令牌 enterprise_id="personal"）。"""

import base64
import json
import sys
import types
import unittest

from admin import wb_login


def _jwt(payload: dict) -> str:
    def seg(obj) -> str:
        raw = json.dumps(obj).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return f"{seg({'alg': 'none'})}.{seg(payload)}."


def _credential(enterprise_id: str) -> str:
    return json.dumps(
        {
            "account": {"uid": "u-1", "nickname": "t"},
            "auth": {
                "accessToken": _jwt({"enterprise_id": enterprise_id}),
                "refreshToken": "r-1",
                "expiresIn": 3600,
            },
        }
    )


class PersonalSentinelTests(unittest.TestCase):
    def test_normalize_drops_sentinels(self):
        for sentinel in ("personal", "PERSONAL", "default", "none", "null", "0", "-"):
            self.assertEqual(wb_login._normalize_enterprise_id(sentinel), "")
        self.assertEqual(wb_login._normalize_enterprise_id("ent-123"), "ent-123")
        self.assertEqual(wb_login._normalize_enterprise_id(None), "")

    def test_real_enterprise_passes_through_untouched(self):
        src = _credential("ent-123")
        fake = types.SimpleNamespace(
            CredentialManager=types.SimpleNamespace(
                from_json=lambda _s: (_ for _ in ()).throw(AssertionError("不该刷新"))
            )
        )
        saved = sys.modules.get("converter")
        sys.modules["converter"] = fake
        try:
            self.assertEqual(wb_login._refresh_personal_sentinel(src), src)
        finally:
            if saved is not None:
                sys.modules["converter"] = saved
            else:
                sys.modules.pop("converter", None)

    def test_sentinel_triggers_one_refresh(self):
        src = _credential("personal")
        updated = _credential("ent-999")
        calls = []

        class CM:
            @classmethod
            def from_json(cls, s):
                calls.append(json.loads(s)["account"]["uid"])
                return cls()

            def force_refresh(self):
                calls.append("refresh")

            def export_json(self):
                return updated

        saved = sys.modules.get("converter")
        sys.modules["converter"] = types.SimpleNamespace(CredentialManager=CM)
        try:
            self.assertEqual(wb_login._refresh_personal_sentinel(src), updated)
        finally:
            if saved is not None:
                sys.modules["converter"] = saved
            else:
                sys.modules.pop("converter", None)
        self.assertEqual(calls, ["u-1", "refresh"])

    def test_refresh_failure_keeps_original(self):
        src = _credential("personal")

        class CM:
            @classmethod
            def from_json(cls, _s):
                raise RuntimeError("网络抖动")

        saved = sys.modules.get("converter")
        sys.modules["converter"] = types.SimpleNamespace(CredentialManager=CM)
        try:
            self.assertEqual(wb_login._refresh_personal_sentinel(src), src)
        finally:
            if saved is not None:
                sys.modules["converter"] = saved
            else:
                sys.modules.pop("converter", None)


if __name__ == "__main__":
    unittest.main()
