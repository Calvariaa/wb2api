"""OneID jar：加密信封往返 / 落库存取 / 域名分组注入 / 坏数据兜底。"""

import unittest

import httpx
from cryptography.exceptions import InvalidTag
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from admin import oneid_jar, secret_box_lite
from admin.db import Base
from admin.models import SystemSetting


def _memory_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False)()


class SecretBoxLiteTests(unittest.TestCase):
    def test_roundtrip_and_aad_binding(self):
        ct = secret_box_lite.encrypt("hello", aad="oneid:42")
        self.assertTrue(ct.startswith("enc:v1:"))
        self.assertEqual(secret_box_lite.decrypt(ct, aad="oneid:42"), "hello")
        # aad 不匹配必须解不开（防串号）：AESGCM 层抛 InvalidTag
        with self.assertRaises(InvalidTag):
            secret_box_lite.decrypt(ct, aad="oneid:43")

    def test_idempotent_on_ciphertext_and_empty(self):
        ct = secret_box_lite.encrypt("x", aad="a")
        self.assertEqual(secret_box_lite.encrypt(ct, aad="a"), ct)
        self.assertEqual(secret_box_lite.encrypt("", aad="a"), "")

    def test_fresh_ciphertext_each_call(self):
        a = secret_box_lite.encrypt("x", aad="a")
        b = secret_box_lite.encrypt("x", aad="a")
        self.assertNotEqual(a, b)  # 随机 IV


class OneIdJarTests(unittest.TestCase):
    def _client_with(self, *cookies):
        client = httpx.Client()
        for name, value, domain in cookies:
            client.cookies.set(name, value, domain=domain, path="/")
        return client

    def test_save_load_roundtrip(self):
        db = _memory_db()
        client = self._client_with(
            ("session", "abc123" * 40, "workbuddy.cn"),
            ("__Secure-keycloak_session", "kc-token", "workbuddy.cn"),
            ("p_uin", "o12345", "account.tencent.com"),
        )
        n = oneid_jar.save(db, "u1", client)
        self.assertGreaterEqual(n, 3)
        cookies, saved_at = oneid_jar.load(db, "u1")
        self.assertGreater(saved_at, 0)
        names = {c["n"] for c in cookies}
        self.assertIn("session", names)
        self.assertIn("__Secure-keycloak_session", names)
        self.assertIn("p_uin", names)
        # 每个 (名字, 组) 只存一条
        groups = {(c["n"], c["g"]) for c in cookies}
        self.assertEqual(len(groups), n)

    def test_grouping_rules(self):
        db = _memory_db()
        client = self._client_with(
            ("console_csrf", "x", "workbuddy.cn"),        # keycloak 组
            ("skey", "y", "account.tencent.com"),          # oneid 组
            ("9c412d6095037d16", "z" * 300, "workbuddy.cn")  # 认不出 → host 组
        )
        oneid_jar.save(db, "u2", client)
        cookies, _ = oneid_jar.load(db, "u2")
        by_name = {c["n"]: c for c in cookies}
        self.assertEqual(by_name["console_csrf"]["g"], oneid_jar.GROUP_KEYCLOAK)
        self.assertEqual(by_name["skey"]["g"], oneid_jar.GROUP_ONEID)
        host = by_name["9c412d6095037d16"]
        self.assertEqual(host["g"], oneid_jar.GROUP_HOST)
        self.assertEqual(host["d"], "workbuddy.cn")

    def test_inject_expands_host_group_to_all_domains(self):
        loaded = [{"n": "9c412d6095037d16", "v": "z", "g": "host", "d": "workbuddy.cn"},
                  {"n": "skey", "v": "y", "g": "oneid"}]
        jar = oneid_jar.inject(loaded)
        # 认不出名字 → keycloak 组两域 + oneid 组三域 + 落库域 全挂
        domains = {c.domain for c in jar.jar}
        self.assertIn(".workbuddy.cn", domains)
        self.assertIn(".account.tencent.com", domains)
        self.assertIn("workbuddy.cn", domains)

    def test_aad_prevents_cross_uid_read(self):
        db = _memory_db()
        oneid_jar.save(db, "uA", self._client_with(("skey", "A", "tencent.com")))
        oneid_jar.save(db, "uB", self._client_with(("skey", "B", "tencent.com")))
        self.assertEqual(oneid_jar.load(db, "uB")[0][0]["v"], "B")

    def test_tampered_ciphertext_means_no_jar(self):
        db = _memory_db()
        oneid_jar.save(db, "u3", self._client_with(("skey", "A", "tencent.com")))
        row = db.get(SystemSetting, oneid_jar.KEY.format("u3"))
        row.value = row.value[:-8] + "deadbeef"
        db.commit()
        self.assertEqual(oneid_jar.load(db, "u3"), ([], 0))
        self.assertFalse(oneid_jar.fresh(db, "u3"))

    def test_missing_and_empty_paths(self):
        db = _memory_db()
        self.assertEqual(oneid_jar.load(db, "nope"), ([], 0))
        self.assertFalse(oneid_jar.fresh(db, "nope"))
        self.assertEqual(oneid_jar.save(db, "", self._client_with(("a", "b", "c"))), 0)
        self.assertEqual(oneid_jar.save(db, "u4", None), 0)
        self.assertEqual(oneid_jar.save(db, "u4", httpx.Client()), 0)  # 空 jar 不动库

    def test_drop(self):
        db = _memory_db()
        oneid_jar.save(db, "u5", self._client_with(("skey", "A", "tencent.com")))
        self.assertTrue(oneid_jar.drop(db, "u5"))
        self.assertFalse(oneid_jar.drop(db, "u5"))
        self.assertEqual(oneid_jar.load(db, "u5"), ([], 0))

    def test_summary_shape(self):
        db = _memory_db()
        oneid_jar.save(db, "u6", self._client_with(("skey", "A", "tencent.com")))
        s = oneid_jar.summary(db, "u6")
        self.assertEqual(s["count"], 1)
        self.assertIn("(host)", s["domains"])
        self.assertEqual(s["age_days"], 0.0)


if __name__ == "__main__":
    unittest.main()
