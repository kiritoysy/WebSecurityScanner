import json
import os
from datetime import datetime

from scanner.base import SEVERITY_ORDER


def calculate_risk(findings):
    """根据检测结果计算整体风险等级。"""
    if not findings:
        return "INFO"

    highest = max(
        SEVERITY_ORDER.get(item.get("severity", "INFO").upper(), 0)
        for item in findings
    )
    for level, score in SEVERITY_ORDER.items():
        if score == highest:
            return level
    return "INFO"


def _assign_ids(findings):
    """给每条结果编号，格式 模块缩写-序号，方便报告里引用和逐条跟踪。"""
    counters = {}
    for item in findings:
        module = item.get("module", "misc")
        counters[module] = counters.get(module, 0) + 1
        item["id"] = f"{module[:3].upper()}-{counters[module]:03d}"
    return findings


def generate_report(target, status_code, findings, duration=0.0):
    """生成结构化安全检测报告。"""
    findings = _assign_ids(findings)
    findings.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity", "INFO"), 0), reverse=True)

    summary = {"total": len(findings), "high": 0, "medium": 0, "low": 0, "info": 0}
    for item in findings:
        key = item.get("severity", "INFO").lower()
        if key in summary:
            summary[key] += 1

    return {
        "target": target,
        "scan_time": datetime.now().astimezone().isoformat(timespec="seconds"),
        "status_code": status_code,
        "duration_seconds": round(duration, 2),
        "summary": summary,
        "overall_risk": calculate_risk(findings),
        "findings": findings,
    }


def save_report(report, output_dir="reports"):
    """将检测报告保存为 JSON 文件，返回文件路径。"""
    os.makedirs(output_dir, exist_ok=True)

    host = (
        report.get("target", "unknown")
        .split("://")[-1]
        .split("/")[0]
        .replace(":", "_")
        .replace(".", "_")
    )
    filename = f"scan_report_{host}_{datetime.now():%Y%m%d_%H%M%S}.json"
    filepath = os.path.join(output_dir, filename)

    with open(filepath, "w", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=4)

    return filepath


def format_console(report):
    """把报告渲染成终端可读的文本摘要。"""
    marks = {"HIGH": "[高]", "MEDIUM": "[中]", "LOW": "[低]", "INFO": "[信]"}
    summary = report["summary"]

    lines = [
        "",
        "=" * 62,
        f"目标      : {report['target']}",
        f"状态码    : {report['status_code']}",
        f"扫描耗时  : {report['duration_seconds']} 秒",
        f"综合风险  : {report['overall_risk']}",
        f"结果统计  : 共 {summary['total']} 项"
        f"（高 {summary['high']} / 中 {summary['medium']}"
        f" / 低 {summary['low']} / 信息 {summary['info']}）",
        "=" * 62,
    ]

    if not report["findings"]:
        lines.append("未发现安全问题。")
        return "\n".join(lines)

    for item in report["findings"]:
        lines.append("")
        lines.append(f"{marks.get(item['severity'], '[?]')} [{item['id']}] {item['name']}")
        lines.append(f"     模块: {item['module_name']}")
        if item.get("evidence"):
            lines.append(f"     证据: {item['evidence']}")
        lines.append(f"     说明: {item['description']}")
        if item.get("recommendation"):
            lines.append(f"     建议: {item['recommendation']}")

    return "\n".join(lines)