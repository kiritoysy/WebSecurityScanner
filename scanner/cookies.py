from scanner.base import make_finding

MODULE = "cookies"

# 名字里有这些词的 Cookie 大概率是会话凭证，缺 HttpOnly 时危害直接上升到 HIGH
SESSION_HINTS = (
    "session", "sess", "sid", "token", "auth",
    "jwt", "jsessionid", "phpsessid", "remember",
)


def _get_set_cookies(response):
    """取出响应里所有 Set-Cookie 原始字符串。"""

    raw = getattr(response, "raw", None)     # 读取属性raw
    if raw is not None and hasattr(raw.headers, "getlist"):
        return raw.headers.getlist("Set-Cookie")
    return []


def _parse_set_cookie(raw):
    """把一条 Set-Cookie 拆成 (名字, 属性字典)。"""
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs = {}
    for part in parts[1:]:
        if "=" in part:
            key, val = part.split("=", 1)
            attrs[key.strip().lower()] = val.strip()
        else:
            attrs[part.lower()] = ""
    return name, attrs


def check_cookies(response, url=""):
    """检测 HTTP 响应中 Cookie 的安全属性，返回 findings 列表。"""
    is_https = url.lower().startswith("https://")
    findings = []

    for raw in _get_set_cookies(response):
        name, attrs = _parse_set_cookie(raw)
        if not name:
            continue

        is_session = any(hint in name.lower() for hint in SESSION_HINTS)

        if "httponly" not in attrs:
            findings.append(make_finding(
                module=MODULE,
                name=f"Cookie {name} 缺少 HttpOnly",
                severity="HIGH" if is_session else "MEDIUM",
                description="未设置 HttpOnly，JavaScript 可通过 document.cookie 读取该 Cookie，若它是会话凭证且站点存在 XSS，攻击者可直接窃取并接管用户会话。",
                evidence=f"Set-Cookie: {name}=...; 未包含 HttpOnly",
                recommendation="为所有会话 Cookie 添加 HttpOnly 属性。",
            ))

        if "secure" not in attrs:
            findings.append(make_finding(
                module=MODULE,
                name=f"Cookie {name} 缺少 Secure",
                severity="MEDIUM" if is_https else "INFO",
                description="未设置 Secure，该 Cookie 可能在 HTTP 明文连接中被发送，易被同网络下的攻击者嗅探。",
                evidence=f"Set-Cookie: {name}=...; 未包含 Secure",
                recommendation="在 HTTPS 站点为 Cookie 添加 Secure 属性。",
            ))

        if "samesite" not in attrs:
            findings.append(make_finding(
                module=MODULE,
                name=f"Cookie {name} 缺少 SameSite",
                severity="MEDIUM",
                description="未设置 SameSite，浏览器在跨站请求中仍会携带该 Cookie，存在 CSRF 风险。",
                evidence=f"Set-Cookie: {name}=...; 未包含 SameSite",
                recommendation="添加 SameSite=Lax 或 Strict；敏感操作配合 CSRF Token。",
            ))

    return findings