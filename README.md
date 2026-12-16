# WebSecurityScanner

一个用 Python 编写的 Web 安全检测与辅助分析工具，面向授权测试场景，检测常见的安全配置缺失与反射型 XSS。

> **免责声明**：本工具仅可用于已获得书面授权的安全测试。在任何未授权目标上使用均属违法行为，使用者需自行承担全部法律责任。

## 功能

| 模块 | 检测内容 | 风险分级依据 |
|---|---|---|
| `scanner/headers.py` | CSP / HSTS / X-Frame-Options / X-Content-Type-Options / Referrer-Policy | 按缺失后的实际危害分级，HSTS 在 HTTP 站点降为 INFO |
| `scanner/cookies.py` | Secure / HttpOnly / SameSite | 会话类 Cookie 缺 HttpOnly 升为 HIGH |
| `scanner/xss.py` | 反射型 XSS | 两阶段检测：先确认反射点，再判断是否转义 |
| `utils/report.py` | 报告生成 | 按风险排序、自动编号、输出 JSON + 终端摘要 |

## 设计要点

**统一结果模型。** 所有模块通过 `scanner/base.py` 的 `make_finding()` 产出统一结构，报告模块无需为每个检测器写适配代码。每条结果都带 `evidence` 字段记录请求/响应的具体证据，对应安服交付报告里"每条漏洞必须有证据"的要求。

**两阶段 XSS 检测。** 直接注入 `<script>` 探测会带来高误报：被转义时无法区分"参数没反射"和"反射了但被编码"。本工具先注入唯一随机标记确认反射点，再注入特殊字符探针判断转义情况，最终能给出"有反射但已 HTML 编码，当前不可利用"这类精确结论，而不是笼统报 HIGH。

**分级而非一律高危。** 缺 CSP 属于纵深防御缺失，标 MEDIUM 而非 HIGH；HTTP 站点缺 HSTS 无实际意义，降为 INFO。分级依据写在每个检测项的 `description` 里。

## 安装

```bash
pip install -r requirements.txt
```

## 测试

18 个单元测试覆盖四个模块的判定逻辑，用假响应对象验证，不发真实请求。

```bash
python tests/test_scanner.py
```

端到端验证需要另起一个本地靶场，见 `tests/` 说明或自行搭建 DVWA 类环境。

## 使用

```bash
# 单个目标
python main.py -u http://127.0.0.1:5000

# 带参数的目标
python main.py -u "http://127.0.0.1:5000/search?q=test" -t 15

# 批量扫描
python main.py -f urls.txt -o reports/

# 只看终端结果，不存文件
python main.py -u http://127.0.0.1:5000 --no-save

# 跳过 XSS 模块（XSS 模块开发中）
python main.py -u http://127.0.0.1:5000 --skip-xss
```

## 输出示例

```
[高] [COO-001] Cookie sessionid 缺少 HttpOnly
     模块: Cookie 安全属性
     证据: Set-Cookie: sessionid=...; 未包含 HttpOnly
     说明: 未设置 HttpOnly，JavaScript 可通过 document.cookie 读取该 Cookie...
     建议: 为所有会话 Cookie 添加 HttpOnly 属性。
```

报告同时保存为 JSON，包含 `target` / `scan_time` / `summary` / `overall_risk` / `findings` 字段。

## 项目结构

```
WebSecurityScanner/
├── main.py                 # CLI 入口与扫描编排
├── scanner/
│   ├── base.py             # 统一结果模型与风险等级
│   ├── headers.py          # 安全响应头检测
│   ├── cookies.py          # Cookie 属性检测
│   └── xss.py              # 反射型 XSS 检测
├── utils/
│   └── report.py           # 报告生成与终端渲染
├── tests/
│   └── test_scanner.py     # 单元测试
├── reports/                # 扫描报告输出目录
└── requirements.txt
```

## 后续计划

- 并发扫描多目标
- 被动爬虫自动发现更多注入点
- CORS 配置错误检测
- HTML 格式报告

## 作者

余松耘 · 成都信息工程大学 信息安全