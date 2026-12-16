"""Web 安全检测与辅助分析工具。
    python main.py --url http://127.0.0.1:5000
    python main.py -u http://127.0.0.1:5000
    python main.py -f urls.txt --output reports/
"""

import argparse
import sys
import time

import requests

# UTF-8，解决乱码
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from scanner.headers import check_security_headers
from scanner.cookies import check_cookies
from scanner.xss import detect as detect_xss
from utils.report import generate_report, save_report, format_console

WARNNING= """
+--------------------------------------------------------------+
|          Web 安全检测与辅助分析工具  v1.0                         |
|  仅可用于已获得书面授权的目标或本地靶场网站，未授权测试属违法行为         |
+--------------------------------------------------------------+
"""


def _normalize_url(url):
    url = url.strip()
    if not url:
        return None
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    return url


def scan(url, timeout=10, skip_xss=False):
    """对单个目标执行全部检测，返回 (report, response)。"""
    started = time.time()
    session = requests.Session()
    session.headers["User-Agent"] = "WebSecurityScanner/1.0"

    response = session.get(url, timeout=timeout, allow_redirects=True)
    findings = []

    findings += check_security_headers(response.headers, url=response.url)
    findings += check_cookies(response, url=response.url)

    if not skip_xss:
        try:
            findings += detect_xss(response.url, timeout=timeout, session=session)
        except NotImplementedError as exc:
            print(f"[跳过] XSS 检测模块尚未实现: {exc}")
        except requests.RequestException as exc:
            print(f"[警告] XSS 检测请求失败: {exc}")

    report = generate_report(
        target=response.url,
        status_code=response.status_code,
        findings=findings,
        duration=time.time() - started,
    )
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Web 安全检测与辅助分析工具（仅限授权测试）",
    )
    parser.add_argument("-u", "--url", help="目标 URL")
    parser.add_argument("-f", "--file", help="从文件批量读取目标，每行一个 URL")
    parser.add_argument("-o", "--output", default="reports", help="报告输出目录（默认 reports）")
    parser.add_argument("-t", "--timeout", type=int, default=10, help="请求超时秒数（默认 10）")
    parser.add_argument("--skip-xss", action="store_true", help="跳过反射型 XSS 检测")
    parser.add_argument("--no-save", action="store_true", help="只在终端输出，不保存报告文件")
    args = parser.parse_args(argv)

    print(WARNNING)

    targets = []
    if args.url:
        targets.append(args.url)
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as file:
                targets += [line.strip() for line in file if line.strip()]
        except OSError as exc:
            print(f"读取目标文件失败: {exc}")
            return 1

    if not targets:
        # 没传参数时（比如在 PyCharm 里直接点运行），改成交互式输入，
        # 免得每次都要去配置脚本参数
        try:
            raw = input("请输入目标 URL: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 1
        if not raw:
            parser.print_help()
            return 1
        targets.append(raw)
        print()

    exit_code = 0
    for raw in targets:
        url = _normalize_url(raw)
        if not url:
            continue

        print(f"\n>>> 正在检测: {url}")
        try:
            report = scan(url, timeout=args.timeout, skip_xss=args.skip_xss)
        except requests.RequestException as exc:
            print(f"[失败] 无法连接目标: {exc}")
            exit_code = 2
            continue

        print(format_console(report))

        if not args.no_save:
            path = save_report(report, output_dir=args.output)
            print(f"\n报告已保存: {path}")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())