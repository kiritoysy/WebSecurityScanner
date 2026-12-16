"""反射型 XSS 检测模块。

采用两阶段检测，先确认参数是否反射，再判断反射内容是否被转义。
两阶段设计的目的不是提高准确率，而是让报告能给出有信息量的结论：
区分「参数未反射」「反射但已编码」「反射但被过滤」三种情况。
"""

import random
import string
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

import requests

from scanner.base import make_finding

MODULE = "xss"

# 第二阶段用的探针。选 svg/onload 而不是 <script>，因为很多站点只在
# <script> 上做过滤，用别的标签能更真实地反映过滤是否彻底。
XSS_PROBE = "\"><svg/onload=alert(1)>"


def _random_marker():
    """生成一个随机标记，避免和页面里原有内容撞车。"""
    return "zqx" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))


def _inject(url, param, payload):
    """把 payload 塞进指定 query 参数，返回新 URL。"""
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    query[param] = [payload]
    return urlunparse(parsed._replace(query=urlencode(query, doseq=True)))


def detect(url, timeout=10, session=None):
    """检测 URL 的 query 参数是否存在反射型 XSS。

    返回 findings 列表（没有发现问题就返回空列表）。

    ------------------------------------------------------------------
    两阶段检测思路（这是整个项目最值得讲的设计，面试必问）
    ------------------------------------------------------------------

    阶段一：只确认"这个参数会不会被反射到响应里"
        注入一个无害的唯一标记，比如 zqxa1b2c3d4。
        如果响应里能找到这个标记 → 这个参数会反射。
        找不到 → 参数不回显，直接跳过，不要浪费时间。

    阶段二：确认"反射出来的时候有没有被转义"
        对只在阶段一命中的参数，注入带特殊字符的探针 XSS_PROBE。
        看响应里的 < > " 有没有被转成 &lt; &gt; &quot;

        - 探针原样出现在响应里  → 报 HIGH，这是可用的反射型 XSS
        - 探针被转义了         → 报 INFO，说明有反射点但已做 HTML 编码
        - 探针完全没出现       → 说明这个参数对特殊字符做了丢弃/拦截，
                                  报 INFO 或不报都行

    为什么要分两步？
        如果一上来就拿 <script> 去打，被转义了你根本分不清是
        "参数没反射" 还是 "反射了但被转义"。报告里写不清楚，误报率还高。
        分两步之后你能给出精确结论：
          "参数 q 会反射但已做 HTML 实体编码，当前不可利用" —— 这种话
        比笼统报一个 HIGH 专业得多，也直接回答了面试官问的"你怎么降误报"。

    ------------------------------------------------------------------
    参考：阶段一可以这样写
    ------------------------------------------------------------------
        marker = _random_marker()
        resp = session.get(_inject(url, param, marker), timeout=timeout)
        if marker not in resp.text:
            continue
    """

    session = session or requests.Session()
    params = list(parse_qs(urlparse(url).query).keys())
    if not params:
        return []

    findings = []

    for param in params:
        # ---------- 阶段一：判断该参数会不会反射到页面 ----------
        marker = _random_marker()
        probe_url = _inject(url, param, marker)
        resp = session.get(probe_url, timeout=timeout)

        if marker not in resp.text:
            # 参数不回显，注入什么都没用，跳过
            continue

        # ---------- 阶段二：判断反射出来时有没有被转义 ----------
        resp = session.get(_inject(url, param, XSS_PROBE), timeout=timeout)
        body = resp.text

        if XSS_PROBE in body:
            # 探针里的 " < > 全部原封不动进了响应，浏览器会当成标签执行
            findings.append(make_finding(
                module=MODULE,
                name=f"参数 {param} 存在反射型 XSS",
                severity="HIGH",
                description="参数值未经转义直接输出到 HTML 响应中，攻击者可构造恶意链接，诱导受害者点击后在目标域下执行任意 JavaScript。",
                evidence=f"参数 {param} 注入 {XSS_PROBE} 后原样出现在响应体中",
                recommendation="对输出到 HTML 的不可信数据做 HTML 实体编码；配合 CSP 作为纵深防御。",
            ))
        elif "&lt;svg" in body:
            # 特殊字符被 HTML 实体编码了，有反射点但当前不可利用
            findings.append(make_finding(
                module=MODULE,
                name=f"参数 {param} 存在反射但已 HTML 编码",
                severity="INFO",
                description="参数值会被反射到响应中，但 < > 等特殊字符已被 HTML 实体编码，当前不可用于执行脚本。若后续编码逻辑调整则可能变为可利用。",
                evidence=f"参数 {param} 的 <svg 被编码为 &lt;svg，反射点存在但已转义",
                recommendation="保持现有编码逻辑；如需更强保障可引入 CSP。",
            ))
        else:
            # 探针整体被丢弃/拦截，说明对特殊字符做了过滤
            findings.append(make_finding(
                module=MODULE,
                name=f"参数 {param} 对特殊字符做了过滤",
                severity="INFO",
                description="参数存在反射，但注入的探针未被原样输出，服务端对特殊字符做了丢弃或拦截处理。可能是过滤规则，也可能是类型校验。",
                evidence=f"参数 {param} 注入 {XSS_PROBE} 后未在响应中原样出现",
                recommendation="建议人工确认过滤逻辑是否覆盖所有上下文（属性、JS、URL）。",
            ))

    return findings