"""OneID 会话 Cookie jar 的存取 —— 重登（jar_relogin）要持久化的全部状态。

为什么存 jar 而不是 Chrome profile
--------------------------------
`PhoneLoginSession` 持有自己的 `httpx.Client`（见 `wb_login` 头部），它的
cookie jar 就是登录态的全部：横跨 `workbuddy.cn` 与
`oauth2.account.tencent.com`，序列化出来 2~5KB/号。refresh token 被上游批量
吊销（12153 invalid_grant）时，OneID 会话若还在，重走授权链第 5 步
`GET /v1/authorize` 直接 302 带 code 回来，发码/验码整段跳过 —— 重登成本
变成 3~6 个请求、1~2 秒/号、零进程、不要短信。

存哪
----
`SystemSetting` 键值表 + `secret_box_lite` 加密，零迁移。`aad` 绑 uid，
避免拿 A 号的密文去解 B 号（同一份密钥下也要防串号）。

怎么进来
--------
**唯一来源**：短信登录收尾（`routers/login.py::_verify_and_store`）里
`oneid_jar.save(db, uid, sess.client)` 自动捕获。本模块**不提供**从浏览器
cURL/HAR 导入的入口 —— 实测上游继任仓的 `parse_cookie_source()` 同样没有
调用者，文字上承诺的入口并不存在；真要人工导入，将来在这里补，别指望现成的。
"""
from __future__ import annotations

import json
import time

import httpx

from admin import secret_box_lite
from admin.models import SystemSetting

#: 键前缀。`SystemSetting.key` 是 String(120)，uid 最长 64 位，够用。
KEY = "wb:oneid_jar:{}"

#: jar 多久没刷新就排进「主动续期」队列。只影响调度，不影响能否使用。
#: OneID 会话的实际 TTL 上游没公开，20 天是按「到期前预热」取的保守起点。
FRESH_S = int(20 * 86400)

# ---- cookie 的域名分组 -----------------------------------------------------
# 落库时**按 cookie 名存一条、域名存「组名」**，注入时再展开到具体域。
# 直接把展开后的每个域都存一行，会让 14 条变成 70 条，加上 `session` 这种
# 1.5KB 的长值就可能把 SystemSetting.value 撑爆（上游实测 1406 Data too long）。
# 名字认不出组的一律进 GROUP_HOST：注入时「全挂」到所有候选域 —— 宁可多挂
# （服务端忽略不认识的 cookie），漏挂是致命的（授权链静默退回登录页，
# 表面现象只是「jar 不可用」，看不出是挂载问题）。

GROUP_KEYCLOAK = "keycloak"
GROUP_ONEID = "oneid"
GROUP_HOST = "host"

_MARK_KEYCLOAK = ("keycloak", "kc_", "auth_session", "console", "csrf", "wb_")
_MARK_ONEID = ("uin", "skey", "p_skey", "p_uin", "pt4", "ptui", "oneid", "rk",
               "qq_", "wx_", "openid", "accesstoken", "refresh_token", "uskey")

_DOMAIN_KEYCLOAK = (".workbuddy.cn", ".codebuddy.cn")
_DOMAIN_ONEID = (".tencent.com", ".account.tencent.com",
                 ".oauth2.account.tencent.com")

_GROUPS = {
    GROUP_KEYCLOAK: _DOMAIN_KEYCLOAK,
    GROUP_ONEID: _DOMAIN_ONEID,
}


def _aad(uid: str) -> bytes:
    return f"oneid:{uid}".encode("utf-8")


def _group_of(name: str) -> str:
    lowered = name.lower()
    if any(k in lowered for k in _MARK_KEYCLOAK):
        return GROUP_KEYCLOAK
    if any(k in lowered for k in _MARK_ONEID):
        return GROUP_ONEID
    return GROUP_HOST


# ---------------------------------------------------------------------------
# 存取
# ---------------------------------------------------------------------------

def save(db, uid: str, client) -> int:
    """把 client 的 cookie jar 加密落库，返回写入条数。

    接受 `httpx.Client`、裸 `httpx.Cookies` 或 None（None/空 jar 不落库）。
    """
    if not uid or client is None:
        return 0
    jar = getattr(client, "cookies", client)
    rows: dict[tuple[str, str], dict] = {}
    for c in getattr(jar, "jar", []) or []:
        name = str(c.name or "").strip()
        if not name:
            continue
        group = _group_of(name)
        domain = str(getattr(c, "domain", "") or "")
        # 名字认得出组就按组存；认不出但 jar 里有具体域，就把域记进 host 组
        if group == GROUP_HOST and domain:
            rows[(name, GROUP_HOST)] = {"n": name, "v": c.value, "g": GROUP_HOST, "d": domain}
        else:
            rows[(name, group)] = {"n": name, "v": c.value, "g": group}
    cookies = list(rows.values())
    if not cookies:
        return 0
    payload = secret_box_lite.encrypt(
        json.dumps({"c": cookies, "t": int(time.time())}, ensure_ascii=False),
        aad=_aad(uid))
    key = KEY.format(uid)
    row = db.get(SystemSetting, key)
    if row is None:
        db.add(SystemSetting(key=key, value=payload))
    else:
        row.value = payload
    db.commit()
    return len(cookies)


def load(db, uid: str) -> tuple[list[dict], int]:
    """返回 (cookie 列表, 上次保存时刻)。

    **绝不抛异常**：解不开密文、结构损坏，一律当「没有 jar」处理 ——
    调用方据此走下级阶梯，不能因为一条坏数据把整个重登任务打挂。
    """
    if not uid:
        return [], 0
    try:
        row = db.get(SystemSetting, KEY.format(uid))
    except Exception:
        return [], 0
    if row is None or not row.value:
        return [], 0
    try:
        data = json.loads(secret_box_lite.decrypt(row.value, aad=_aad(uid)))
    except Exception:
        return [], 0
    if not isinstance(data, dict):
        return [], 0
    cookies = data.get("c")
    if not isinstance(cookies, list):
        return [], 0
    return cookies, int(data.get("t") or 0)


def drop(db, uid: str) -> bool:
    """删掉 jar（人工确认永久失效后清理用）。"""
    row = db.get(SystemSetting, KEY.format(uid))
    if row is None:
        return False
    db.delete(row)
    db.commit()
    return True


def inject(loaded: list[dict]) -> httpx.Cookies:
    """把落库的 cookie 列表还原成 httpx 可用的 jar。

    落库时每个名字只存一条、域名存「组名」；这里按组展开成具体域。
    domain 为空时按 host-only 处理（不传 domain 参数），这正是 httpx 对
    「服务端没下发 Domain 属性」的语义。GROUP_HOST（认不出名字的）与旧格式
    都按「全挂」处理：除落库时记录的域外，再补挂所有候选域。
    """
    jar = httpx.Cookies()
    for c in loaded or []:
        name = str(c.get("n") or "").strip()
        if not name:
            continue
        value = str(c.get("v") or "")
        group = str(c.get("g") or "")
        if group in _GROUPS:
            domains: list[str | None] = list(_GROUPS[group])
        elif group == GROUP_HOST:
            raw = str(c.get("d") or "").strip()
            domains = [raw or None]
            for extra in _DOMAIN_KEYCLOAK + _DOMAIN_ONEID:
                if extra not in domains:
                    domains.append(extra)
        else:
            # 兼容旧格式（没有 g 字段，只有 d）
            raw = str(c.get("d") or "").strip()
            domains = [raw or None]
        path = str(c.get("p") or "/").strip() or "/"
        for domain in domains:
            try:
                if domain:
                    jar.set(name, value, domain=domain, path=path)
                else:
                    jar.set(name, value, path=path)
            except Exception:
                continue
    return jar


def fresh(db, uid: str) -> bool:
    """jar 是否还在「刚存过」的窗口内。没有 jar 视为不新鲜。"""
    _cookies, saved_at = load(db, uid)
    return bool(saved_at) and (time.time() - saved_at) <= FRESH_S


def summary(db, uid: str) -> dict:
    """排障用一行摘要，不参与业务判断。"""
    cookies, saved_at = load(db, uid)
    domains = sorted({c.get("d") or "(host)" for c in cookies})
    return {
        "count": len(cookies),
        "domains": domains,
        "saved_at": saved_at,
        "age_days": round((time.time() - saved_at) / 86400, 1) if saved_at else None,
    }
