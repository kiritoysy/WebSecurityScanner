"""所有检测模块共用的结果数据结构。

每个检测模块都必须通过 make_finding() 产出结果，保证 report 模块
拿到的是统一格式，不用再为每个模块写适配代码。
"""

SEVERITY_ORDER = {
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

MODULE_NAMES = {
    "headers": "HTTP 安全响应头",
    "cookies": "Cookie 安全属性",
    "xss": "反射型 XSS",
}


def make_finding(module, name, severity, description,
                 evidence="", recommendation="", category=None):
    """构造一条检测结果。

    evidence 是这里最关键的字段：安服交付的漏洞报告里，每条问题都必须
    能拿出请求/响应证据，否则客户不认。扫描器同理，只报"有问题"却说不清
    在哪看到的，等于误报制造机。
    """
    if severity not in SEVERITY_ORDER:
        raise ValueError(f"非法的风险等级: {severity}，只允许 {list(SEVERITY_ORDER)}")

    return {
        "id": "",
        "module": module,
        "module_name": MODULE_NAMES.get(module, module),
        "category": category or module,
        "name": name,
        "severity": severity,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
    }