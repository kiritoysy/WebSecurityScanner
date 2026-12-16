from scanner.base import make_finding

MODULE = "headers"

# 每个响应头按"缺失后的实际危害"分级。
# 分级依据见 description 里的利用链。
SECURITY_HEADERS = [
    {
        # 第一项CSP
        "header": "Content-Security-Policy",
        "missing_severity": "MEDIUM",
        "description": "未设置内容安全策略(CSP)。CSP 本身不能阻止漏洞产生，但能限制 XSS 触发后脚本的来源与内联执行，属于纵深防御缺失而非直接可利用漏洞。",
        "recommendation": "配置 CSP，建议从 default-src 'self' 起步，逐步收紧 script-src。",
    },
    {
        # 第二项HTTP Strict Transport Security(HSTS)
        "header": "Strict-Transport-Security",
        "missing_severity": "MEDIUM",
        "http_severity": "INFO",  # 该头在"非 HTTPS 站点"缺失时的等级（降为 INFO）
        "description": "未设置 HSTS。浏览器无法得知该站点只应走 HTTPS，首次访问仍可能被降级到 HTTP，存在中间人风险。",
        "recommendation": "在 HTTPS 站点配置 max-age=31536000; includeSubDomains策略同时覆盖所有子域名。",
    },
    {
        # 第三项 X-Frame-Options（防点击劫持）
        "header": "X-Frame-Options",
        "missing_severity": "MEDIUM",
        "description": "未设置 X-Frame-Options。页面可被任意站点通过 iframe 嵌套，攻击者可叠加透明层诱导点击，构成点击劫持。",
        "recommendation": "配置 X-Frame-Options: DENY 或 SAMEORIGIN，或用 CSP frame-ancestors 替代。",
    },
    {
        # 第四项 X-Content-Type-Options(防MIME嗅探)
        "header": "X-Content-Type-Options",
        "missing_severity": "LOW",
        "description": "未设置 X-Content-Type-Options。浏览器可能对响应做 MIME 嗅探，把上传的图片等文件当作脚本执行。",
        "recommendation": "配置 X-Content-Type-Options: nosniff。",
    },
    {
        # 第五项 Referrer-Policy（防 Referer 泄露）
        "header": "Referrer-Policy",
        "missing_severity": "LOW",
        "description": "未设置 Referrer-Policy。跨站跳转时浏览器默认发送 Referer，可能把带敏感参数的完整 URL 泄露给第三方，属于信息泄露。",
        "recommendation": "配置 Referrer-Policy: strict-origin-when-cross-origin。",
    },
]


def check_security_headers(response_headers, url=""):
    """检测 HTTP 响应头中的常见安全配置，返回 findings 列表。"""
    is_https = url.lower().startswith("https://")
    findings = []

    for item in SECURITY_HEADERS:
        header = item["header"]
        value = response_headers.get(header)

        if not value:
            severity = item["missing_severity"]
            # HSTS 只对 HTTPS 站点有意义，HTTP 站点缺失不算风险
            if header == "Strict-Transport-Security" and not is_https:
                severity = item.get("http_severity", severity)

            findings.append(make_finding(
                module=MODULE,
                name=f"缺少 {header}",
                severity=severity,
                description=item["description"],
                evidence=f"响应头中未找到 {header} 字段",
                recommendation=item["recommendation"],
            ))
            continue

        # 已配置但配置不当
        if header == "Content-Security-Policy":
            lowered = value.lower()
            if "unsafe-inline" in lowered or "unsafe-eval" in lowered:
                findings.append(make_finding(
                    module=MODULE,
                    name="CSP 策略过宽",
                    severity="LOW",
                    description="CSP 中包含 unsafe-inline 或 unsafe-eval，允许内联脚本执行，削弱了对 XSS 的缓解效果。",
                    evidence=f"Content-Security-Policy: {value}",
                    recommendation="移除 unsafe-inline/unsafe-eval，改用 nonce 或 hash 白名单。",
                ))

    return findings