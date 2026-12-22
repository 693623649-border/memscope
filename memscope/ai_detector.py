"""两段式内存异常检测：本地零成本规则哨兵 + 外部 LLM API 实时诊断中间件."""

from __future__ import annotations

import json
import re
import ssl
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.request

from .config import ConfigStore, normalize_model_name
from .elastic_guard import detect_training_workload, is_kiri_warmup_active
from .storage import MemoryStorage
from .win32_mem import (
    DESKTOP_ONLY_TRIM_ALLOWLIST,
    PROTECTED_PROCESS_NAMES,
    drop_wsl_page_cache,
    purge_standby_list,
    trim_all_safe_working_sets,
    trim_group_working_sets,
)

GB = 1024 ** 3
MB = 1024 ** 2

SAFE_AUTO_TOOLS: frozenset[str] = frozenset({
    "trim_group_working_set",
    "trim_all_idle_working_sets",
    "drop_wsl_page_cache",
    "purge_standby_cache",
})
MANUAL_ONLY_TOOLS: frozenset[str] = frozenset({"suggest_close_process"})
ALL_ALLOWED_TOOLS: frozenset[str] = SAFE_AUTO_TOOLS | MANUAL_ONLY_TOOLS

TOOL_LABELS: dict[str, str] = {
    "trim_group_working_set": "无损瘦身应用工作集",
    "trim_all_idle_working_sets": "全机安全批量工作集瘦身",
    "drop_wsl_page_cache": "无损回收 WSL2 Linux 页缓存",
    "purge_standby_cache": "清理 Windows Standby 备用缓存",
    "suggest_close_process": "人工确认建议：关闭高占用应用",
}


class ReasoningExhaustedError(RuntimeError):
    """模型思考阶段耗尽了 max_tokens 导致最终正文为空."""


def fmt_gb(b: int) -> str:
    if abs(b) >= GB:
        return f"{b / GB:.2f} GB"
    return f"{b / MB:.0f} MB"


def evaluate_local_alerts(
    analysis: dict[str, Any],
    cfg: dict[str, Any],
    *,
    training_active: bool = False,
) -> list[dict[str, Any]]:
    """纯本地零成本规则哨兵（训练期自动静默 vmmemWSL 正常波动假告警，避免高频误触发大模型）."""
    alerts: list[dict[str, Any]] = []
    sys_mem = analysis["system"]
    rec = analysis["reconciliation"]
    wsl = analysis["wsl"]

    ram_pct = float(sys_mem["memory_load_pct"])
    ram_thresh = float(cfg.get("alert_ram_pct", 82.0))
    if ram_pct >= ram_thresh:
        sev = "critical" if ram_pct >= min(95.0, ram_thresh + 8.0) else "warning"
        alerts.append({
            "code": "HIGH_PHYSICAL_RAM",
            "severity": sev,
            "title": f"物理内存占用偏高 ({ram_pct:.1f}%)",
            "detail": (
                f"已用 {fmt_gb(rec['used_phys_bytes'])} / 总计 {fmt_gb(rec['total_phys_bytes'])}，"
                f"剩余可用 {fmt_gb(rec['avail_phys_bytes'])}（其中 Standby 缓存 {fmt_gb(rec['standby_bytes'])}）。"
            ),
            "metric": f"{ram_pct:.1f}%",
        })

    commit_pct = float(sys_mem["commit_pct"])
    commit_thresh = float(cfg.get("alert_commit_pct", 85.0))
    if commit_pct >= commit_thresh:
        sev = "critical" if commit_pct >= 93.0 else "warning"
        alerts.append({
            "code": "HIGH_COMMIT",
            "severity": sev,
            "title": f"虚拟提交内存 (Commit) 逼近上限 ({commit_pct:.1f}%)",
            "detail": (
                f"已提交 {fmt_gb(rec['commit_total_bytes'])} / 上限 {fmt_gb(rec['commit_limit_bytes'])}。"
                f"超过物理内存的部分会触发大量磁盘换页卡顿，甚至导致程序 OOM 崩溃。"
            ),
            "metric": f"{commit_pct:.1f}%",
        })

    # 单应用提交膨胀黑洞（Private Commit 远大于 Private Working Set）
    for gap_item in analysis.get("top_commit_gaps", [])[:2]:
        if gap_item["commit_gap_bytes"] >= 3 * GB:
            alerts.append({
                "code": f"COMMIT_GAP_{gap_item['group_key']}",
                "severity": "warning",
                "title": f"{gap_item['name']} 存在巨额虚拟提交预留",
                "detail": (
                    f"物理独占仅 {fmt_gb(gap_item['private_ws_bytes'])}，但已提交 {fmt_gb(gap_item['commit_bytes'])} "
                    f"（多出 {fmt_gb(gap_item['commit_gap_bytes'])} 压在 Commit 额度上，常见于模拟器/虚拟机或内存泄漏后换出）。"
                ),
                "metric": f"+{fmt_gb(gap_item['commit_gap_bytes'])}",
            })

    # 内核非分页池异常（驱动内存泄漏典型特征）
    nonpaged_thresh = int(cfg.get("alert_nonpaged_mb", 1800)) * MB
    if rec["kernel_nonpaged_bytes"] >= nonpaged_thresh:
        alerts.append({
            "code": "HIGH_NONPAGED_POOL",
            "severity": "critical" if rec["kernel_nonpaged_bytes"] >= 3 * GB else "warning",
            "title": f"内核非分页池异常偏高 ({fmt_gb(rec['kernel_nonpaged_bytes'])})",
            "detail": "非分页池无法换出到磁盘，持续增长通常指向网卡/VPN/杀毒/虚拟化驱动的内核内存泄漏。",
            "metric": fmt_gb(rec["kernel_nonpaged_bytes"]),
        })

    # 隐性未归因物理内存异常（解释为什么任务管理器进程加不齐）
    total_phys = max(1, rec["total_phys_bytes"])
    hidden_bytes = rec["hidden_shared_driver_bytes"]
    if hidden_bytes >= 4 * GB and (hidden_bytes / total_phys) >= 0.20:
        alerts.append({
            "code": "HIGH_HIDDEN_MEMORY",
            "severity": "info",
            "title": f"系统隐藏/非进程独占内存占比较高 ({fmt_gb(hidden_bytes)})",
            "detail": (
                f"所有进程独占物理内存合计仅 {fmt_gb(rec['process_private_ws_sum_bytes'])}，"
                f"其余 {fmt_gb(hidden_bytes)} 来自共享 DLL/驱动锁定/页表/文件映射缓存，"
                f"另有内核池 {fmt_gb(rec['kernel_total_bytes'])}。"
            ),
            "metric": fmt_gb(hidden_bytes),
        })

    # 5 分钟快速增长（疑似内存泄漏或突增；训练期屏蔽 vmmemWSL 正常容器波动）
    growth_thresh = int(cfg.get("alert_growth_5m_mb", 600)) * MB
    for grower in analysis.get("top_growers", [])[:3]:
        if training_active and grower["group_key"] in ("vmmemwsl", "vmmem"):
            continue
        if grower["delta_5m_bytes"] >= growth_thresh:
            alerts.append({
                "code": f"FAST_GROWTH_{grower['group_key']}",
                "severity": "warning",
                "title": f"{grower['name']} 近 5 分钟净增 {fmt_gb(grower['delta_5m_bytes'])}",
                "detail": (
                    f"当前物理独占 {fmt_gb(grower['private_ws_bytes'])}（Commit {fmt_gb(grower['commit_bytes'])}），"
                    f"属于 {grower['category_label']}，建议核查是否为突增任务或内存泄漏。"
                ),
                "metric": f"+{fmt_gb(grower['delta_5m_bytes'])}/5m",
            })

    # WSL2 缓存未归还宿主机（训练期不报警、不诱导清 WSL 缓存）
    vmmem_ws = rec.get("vmmem_private_ws_bytes", 0)
    if (not training_active) and wsl.get("available") and vmmem_ws >= 2 * GB:
        wsl_cache = int(wsl.get("buffers_bytes", 0)) + int(wsl.get("cached_bytes", 0))
        if wsl_cache >= 1 * GB and (wsl_cache / max(1, vmmem_ws)) >= 0.35:
            alerts.append({
                "code": "WSL_CACHE_HOLD",
                "severity": "info",
                "title": f"WSL2 占用 {fmt_gb(vmmem_ws)}，其中 Linux 缓存占 {fmt_gb(wsl_cache)}",
                "detail": (
                    f"WSL2 内部实际匿名进程内存仅 {fmt_gb(wsl.get('anon_pages_bytes', 0))}，"
                    f"大量内存被 Linux 文件页缓存持有（可通过 .wslconfig 的 autoMemoryReclaim=gradual/dropcache 优化，注意作业期间勿强制 shutdown）。"
                ),
                "metric": fmt_gb(wsl_cache),
            })

    return alerts


def build_diagnostic_prompt(
    analysis: dict[str, Any],
    alerts: list[dict[str, Any]],
    history_recent: list[dict[str, Any]],
    user_question: str = "",
) -> tuple[str, str]:
    """构造高信息密度、低 Token 消耗的内存诊断 System/User Prompt."""
    sys_mem = analysis["system"]
    rec = analysis["reconciliation"]
    wsl = analysis["wsl"]

    lines: list[str] = [
        "【整机内存实况】",
        f"- 物理内存: 已用 {fmt_gb(rec['used_phys_bytes'])} / 总计 {fmt_gb(rec['total_phys_bytes'])} ({sys_mem['memory_load_pct']:.1f}%)，可用 {fmt_gb(rec['avail_phys_bytes'])}",
        f"- 物理账本拆分: 进程独占WS合计 {fmt_gb(rec['process_private_ws_sum_bytes'])} + 内核非分页池 {fmt_gb(rec['kernel_nonpaged_bytes'])} + 内核分页池 {fmt_gb(rec['kernel_paged_bytes'])} + 共享页/驱动锁定/页表缓存 {fmt_gb(rec['hidden_shared_driver_bytes'])} | 内存压缩进程 {fmt_gb(rec['memory_compression_bytes'])}",
        f"- 可用内存细分: Standby 备用缓存 {fmt_gb(rec['standby_bytes'])} | 完全空闲(Zero/Free) {fmt_gb(rec['true_free_bytes'])} | Modified待写页 {fmt_gb(rec['modified_bytes'])}",
        f"- 虚拟提交(Commit): {fmt_gb(rec['commit_total_bytes'])} / 上限 {fmt_gb(rec['commit_limit_bytes'])} ({sys_mem['commit_pct']:.1f}%)，进程Commit合计 {fmt_gb(rec['commit_procs_sum_bytes'])}",
        f"- 系统规模: {sys_mem['process_count']} 进程 / {sys_mem['thread_count']} 线程 / {sys_mem['handle_count']} 句柄",
        "",
        "【按业务用途汇总】",
    ]
    for cat in analysis["categories"]:
        if cat["private_ws_bytes"] >= 30 * MB or cat["commit_bytes"] >= 100 * MB:
            lines.append(
                f"- {cat['label']}: 独占物理 {fmt_gb(cat['private_ws_bytes'])}, Commit {fmt_gb(cat['commit_bytes'])}, "
                f"5m增量 {cat['delta_5m_bytes']/MB:+.0f} MB ({cat['process_count']} 进程)"
            )

    lines.append("")
    lines.append("【Top 12 高占用应用组】")
    for g in analysis["app_groups"][:12]:
        lines.append(
            f"- {g['name']} [{g['category_label']}] x{g['count']}: "
            f"独占WS={fmt_gb(g['private_ws_bytes'])}, Commit={fmt_gb(g['commit_bytes'])}, "
            f"5m增量={g['delta_5m_bytes']/MB:+.0f}MB, 句柄={g['handles']}"
            + (" (受保护)" if g["protected"] else "")
        )

    if analysis.get("top_commit_gaps"):
        lines.append("")
        lines.append("【虚拟提交膨胀 Top 项 (Commit - PrivateWS)】")
        for x in analysis["top_commit_gaps"][:5]:
            lines.append(
                f"- {x['name']}: 独占WS={fmt_gb(x['private_ws_bytes'])}, Commit={fmt_gb(x['commit_bytes'])}, 差值=+{fmt_gb(x['commit_gap_bytes'])}"
            )

    if analysis.get("top_growers"):
        lines.append("")
        lines.append("【近 5 分钟增速最快 Top 项】")
        for x in analysis["top_growers"][:5]:
            lines.append(
                f"- {x['name']} [{x['category_label']}]: +{fmt_gb(x['delta_5m_bytes'])} (现独占 {fmt_gb(x['private_ws_bytes'])})"
            )

    if wsl.get("available"):
        top_wsl = ", ".join(f"{p['name']}({fmt_gb(p['rss_bytes'])})" for p in wsl.get("top_processes", [])[:5])
        lines.append("")
        lines.append("【WSL2 内部实测】")
        lines.append(
            f"- 宿主机 vmmemWSL={fmt_gb(rec['vmmem_private_ws_bytes'])} | Linux内 Total={fmt_gb(wsl['mem_total_bytes'])}, "
            f"Anon进程={fmt_gb(wsl['anon_pages_bytes'])}, Buffers={fmt_gb(wsl['buffers_bytes'])}, Cached={fmt_gb(wsl['cached_bytes'])}"
        )
        if top_wsl:
            lines.append(f"- WSL Top 进程: {top_wsl}")

    if len(history_recent) >= 2:
        first, last = history_recent[0], history_recent[-1]
        span_min = max(0.1, (last["ts"] - first["ts"]) / 60.0)
        lines.append("")
        lines.append(f"【近 {span_min:.1f} 分钟系统趋势】")
        lines.append(
            f"- 物理已用: {fmt_gb(first['used_phys'])} -> {fmt_gb(last['used_phys'])} ({(last['used_phys']-first['used_phys'])/MB:+.0f} MB)"
        )
        lines.append(
            f"- Commit: {fmt_gb(first['commit_total'])} -> {fmt_gb(last['commit_total'])} ({(last['commit_total']-first['commit_total'])/MB:+.0f} MB)"
        )
        lines.append(
            f"- 内核非分页池: {fmt_gb(first['kernel_nonpaged'])} -> {fmt_gb(last['kernel_nonpaged'])} ({(last['kernel_nonpaged']-first['kernel_nonpaged'])/MB:+.0f} MB)"
        )

    if alerts:
        lines.append("")
        lines.append("【本地哨兵当前告警】")
        for a in alerts:
            lines.append(f"- [{a['severity'].upper()}] {a['title']}: {a['detail']}")

    lines.append("")
    lines.append(f"【当前工具运行环境】管理员权限={'是' if sys_mem.get('is_admin') else '否'}，WSL2运行={'是' if wsl.get('running') else '否'}")

    if user_question.strip():
        lines.append("")
        lines.append(f"【用户当前追问】\n{user_question.strip()}")

    system_prompt = (
        "你是 Windows 内核与内存优化专家，内嵌在 MemScope 实时内存管理软件中。\n"
        "【硬性语言要求】你的所有回复（诊断正文、总结、清理理由）必须 100% 使用简体中文，严禁输出英文段落或英文分析。\n"
        "你可以调用以下 MemScope 内存清理工具来生成可执行清理方案：\n"
        "1. `trim_group_working_set` (risk=\"safe\", args={\"group_key\": \"进程名小写如 chrome.exe\"}): 无损瘦身指定非受保护应用工作集，不关闭软件、不丢数据。\n"
        "2. `trim_all_idle_working_sets` (risk=\"safe\", args={\"min_mb\": 50}): 对所有非受保护且大于 min_mb 的闲置应用批量无损瘦身。\n"
        "3. `drop_wsl_page_cache` (risk=\"safe\", args={}): 不关闭 WSL、不中断任务的前提下，通过 drop_caches 无损释放 WSL2 内部 Linux 文件页缓存（当 WSL Buffers+Cached >= 512 MB 时强烈推荐）。\n"
        "4. `purge_standby_cache` (risk=\"safe\", args={}): 清理 Windows Standby 备用缓存（仅在管理员权限=是时推荐）。\n"
        "5. `suggest_close_process` (risk=\"manual_only\", args={\"group_key\": \"进程名小写\"}): 仅向用户展示人工关闭建议（适用于占用极高且疑似闲置的模拟器/大型非核心软件，系统不会自动执行）。\n"
        "【安全禁区】严禁对标注“(受保护)”的进程（如 System/svchost/dwm/vmmemWSL/lody/magpie/agy 等）调用 trim_group_working_set 或 suggest_close_process。\n\n"
        "请严格按以下格式输出（总正文 220~400 字，简洁直击要点）：\n"
        "### 1. 一句话判定\n"
        "首行标明【正常】/【需关注】/【高危异常】，一句话说清当前内存核心去向及是否需要清理。\n"
        "### 2. 核心占用与隐性内存拆解\n"
        "用 3~4 条要点点名进程名与数值（区分物理独占 WS、Commit 提交预留、内核池、共享/驱动隐藏内存、WSL 缓存）。\n"
        "### 3. 智能清理方案说明\n"
        "用 2~3 条要点说明即将执行的无损工具动作与人工建议。\n\n"
        "最后**必须**附上一个合法的 JSON 代码块（仅此一个代码块），供软件自动解析为可执行清理按钮与定时自动清理方案：\n"
        "```json\n"
        "{\n"
        "  \"severity\": \"normal|warning|critical\",\n"
        "  \"summary_zh\": \"不超过50字的中文核心结论\",\n"
        "  \"plan_title\": \"本轮智能清理方案简称（如：WSL缓存回收 + 浏览器瘦身）\",\n"
        "  \"actions\": [\n"
        "    {\"tool\": \"drop_wsl_page_cache\", \"args\": {}, \"risk\": \"safe\", \"expected_reclaim_mb\": 1200, \"reason\": \"中文简短理由\"}\n"
        "  ]\n"
        "}\n"
        "```\n"
        "如果当前内存健康无需任何清理，actions 返回空数组 `[]`。"
    )

    return system_prompt, "\n".join(lines)


def _strip_think_blocks(text: str) -> str:
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE)
    return cleaned.strip()


def parse_model_response(
    raw_content: str,
    alerts: list[dict[str, Any]],
    is_admin: bool = False,
) -> tuple[str, str, str, dict[str, Any]]:
    """解析模型中文正文与末尾 JSON 清理方案，返回 (clean_md, severity, summary_zh, plan_dict)."""
    text = _strip_think_blocks(raw_content or "")
    plan_obj: dict[str, Any] = {"plan_title": "", "actions": []}
    clean_md = text

    # 提取最后一个 ```json ... ``` 或 ``` ... ``` 代码块
    matches = list(re.finditer(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL | re.IGNORECASE))
    parsed_json: dict[str, Any] | None = None
    if matches:
        last_m = matches[-1]
        try:
            candidate = json.loads(last_m.group(1))
            if isinstance(candidate, dict):
                parsed_json = candidate
                # 将原始 JSON 代码块从阅读正文剥离，改为前端可视化方案卡片展示
                clean_md = (text[: last_m.start()] + text[last_m.end() :]).strip()
        except Exception:
            parsed_json = None

    severity, summary_zh = _extract_severity_and_summary(clean_md or text, alerts)

    if parsed_json:
        sev_raw = str(parsed_json.get("severity", "")).strip().lower()
        if sev_raw in ("normal", "warning", "critical"):
            severity = sev_raw
        s_zh = str(parsed_json.get("summary_zh", "")).strip()
        if s_zh:
            summary_zh = s_zh[:140]
        plan_title = str(parsed_json.get("plan_title", "")).strip()[:80]
        raw_actions = parsed_json.get("actions")
        sanitized_actions: list[dict[str, Any]] = []
        seen_keys: set[str] = set()

        if isinstance(raw_actions, list):
            for idx, act in enumerate(raw_actions[:8]):
                if not isinstance(act, dict):
                    continue
                tool = str(act.get("tool", "")).strip()
                if tool not in ALL_ALLOWED_TOOLS:
                    continue
                args = act.get("args") if isinstance(act.get("args"), dict) else {}
                clean_args: dict[str, Any] = {}
                if tool in ("trim_group_working_set", "suggest_close_process"):
                    gk = str(args.get("group_key") or args.get("process_name") or args.get("name") or "").lower().strip()
                    if not gk or gk in PROTECTED_PROCESS_NAMES:
                        continue
                    clean_args["group_key"] = gk
                elif tool == "trim_all_idle_working_sets":
                    try:
                        min_mb = max(20, min(2048, int(args.get("min_mb", 50))))
                    except (TypeError, ValueError):
                        min_mb = 50
                    clean_args["min_mb"] = min_mb

                dedup_sig = f"{tool}:{json.dumps(clean_args, sort_keys=True)}"
                if dedup_sig in seen_keys:
                    continue
                seen_keys.add(dedup_sig)

                # 强制安全风险分级，防模型误标
                risk = "manual_only" if tool in MANUAL_ONLY_TOOLS else "safe"
                requires_admin = (tool == "purge_standby_cache") and (not is_admin)
                try:
                    exp_mb = max(0, int(act.get("expected_reclaim_mb", 0)))
                except (TypeError, ValueError):
                    exp_mb = 0
                reason = str(act.get("reason", "")).strip()[:160] or TOOL_LABELS.get(tool, tool)

                sanitized_actions.append({
                    "index": len(sanitized_actions),
                    "tool": tool,
                    "label": TOOL_LABELS.get(tool, tool),
                    "args": clean_args,
                    "risk": risk,
                    "requires_admin": requires_admin,
                    "expected_reclaim_mb": exp_mb,
                    "reason": reason,
                })

        plan_obj = {
            "plan_title": plan_title or ("智能内存优化方案" if sanitized_actions else "当前无需清理"),
            "actions": sanitized_actions,
        }

    return clean_md, severity, summary_zh, plan_obj


def _normalize_openai_endpoint(base_url: str) -> str:
    url = base_url.strip().rstrip("/")
    if url.endswith("/chat/completions"):
        return url
    if url.endswith("/v1") or url.endswith("/v1beta/openai"):
        return f"{url}/chat/completions"
    return f"{url}/v1/chat/completions"


def _normalize_anthropic_endpoint(base_url: str) -> str:
    url = base_url.strip().rstrip("/")
    if url.endswith("/messages"):
        return url
    if url.endswith("/v1"):
        return f"{url}/messages"
    return f"{url}/v1/messages"


def _extract_severity_and_summary(md_text: str, alerts: list[dict[str, Any]]) -> tuple[str, str]:
    severity = "normal"
    if any(a["severity"] == "critical" for a in alerts) or "高危" in md_text[:120]:
        severity = "critical"
    elif any(a["severity"] == "warning" for a in alerts) or "需关注" in md_text[:120] or "警告" in md_text[:120]:
        severity = "warning"

    summary = ""
    for raw_line in md_text.splitlines():
        line = raw_line.strip().lstrip("#-*• ").strip()
        if not line or line.startswith("1.") or line.startswith("一句话判定"):
            continue
        summary = line[:140]
        break
    if not summary:
        summary = "已完成实时内存诊断"
    return severity, summary


def _normalize_models_endpoint(base_url: str) -> str:
    url = base_url.strip().rstrip("/")
    if url.endswith("/models"):
        return url
    if url.endswith("/chat/completions"):
        return url[: -len("/chat/completions")] + "/models"
    if url.endswith("/messages"):
        return url[: -len("/messages")] + "/models"
    if url.endswith("/v1") or url.endswith("/v1beta/openai"):
        return f"{url}/models"
    return f"{url}/v1/models"


def _is_keyless_local_endpoint(base_url: str) -> bool:
    """仅本地免密推理端（如 Ollama :11434 / LM Studio :1234）允许空 Key；Magpie :3430 需要 gateway key."""
    u = str(base_url or "").lower()
    return any(tok in u for tok in ("127.0.0.1:11434", "localhost:11434", "127.0.0.1:1234", "localhost:1234"))


def _sanitize_api_key(key: str) -> str:
    s = str(key or "").strip()
    if s.lower().startswith("bearer "):
        s = s[7:].strip()
    return s


def _urlopen_smart(req: urllib.request.Request, timeout: int) -> Any:
    """对本机 loopback 地址绕过系统 HTTP/SOCKS 代理直连，外网地址正常走系统环境."""
    host = (urllib.request.urlparse(req.full_url).hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1"):
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return opener.open(req, timeout=timeout)
    ctx = ssl.create_default_context()
    return urllib.request.urlopen(req, timeout=timeout, context=ctx)


def fetch_available_models(
    *,
    base_url: str,
    api_key: str,
    timeout_sec: int = 12,
) -> dict[str, Any]:
    """查询 OpenAI 兼容 /v1/models 列表，自动将 Magpie routing group (group/*) 置顶."""
    if not base_url.strip():
        raise ValueError("未配置 API Base URL")
    endpoint = _normalize_models_endpoint(base_url)
    clean_key = _sanitize_api_key(api_key)
    headers = {"User-Agent": "MemScope/1.0", "Accept": "application/json"}
    if clean_key:
        headers["Authorization"] = f"Bearer {clean_key}"
        headers["x-api-key"] = clean_key
    req = urllib.request.Request(endpoint, headers=headers, method="GET")
    try:
        with _urlopen_smart(req, timeout=timeout_sec) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")[:320]
        except Exception:
            pass
        if exc.code == 401 and not clean_key:
            raise RuntimeError("网关返回 HTTP 401：请先在下方填入 API Key（如 Magpie Gateway Key）后再点击拉取") from exc
        raise RuntimeError(f"拉取模型列表失败 HTTP {exc.code}: {err_body or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"无法连接 {endpoint}: {exc.reason}") from exc

    data = json.loads(raw)
    if isinstance(data, dict):
        items = data.get("data") if isinstance(data.get("data"), list) else data.get("models")
    else:
        items = data
    ids: list[str] = []
    if isinstance(items, list):
        for item in items:
            if isinstance(item, dict):
                mid = item.get("id") or item.get("name") or item.get("model")
                if mid:
                    ids.append(str(mid).strip())
            elif isinstance(item, str) and item.strip():
                ids.append(item.strip())
    groups = sorted({m for m in ids if m.startswith("group/")})
    others = sorted({m for m in ids if not m.startswith("group/")})
    return {
        "endpoint": endpoint,
        "groups": groups,
        "models": groups + others,
    }


def _recommended_max_tokens(effort: str, is_test: bool = False) -> int:
    if is_test:
        if effort in ("high", "xhigh", "max"):
            return 1024
        if effort in ("low", "medium", "minimal"):
            return 512
        return 32
    if effort in ("high", "xhigh", "max"):
        return 8192
    if effort in ("low", "medium"):
        return 4096
    return 2048


def call_external_llm(
    *,
    provider: str,
    base_url: str,
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    reasoning_effort: str = "",
    timeout_sec: int = 45,
    max_tokens: int | None = None,
) -> tuple[str, int]:
    """零第三方依赖调用 OpenAI 兼容或 Anthropic 兼容 API（支持 effort 推理强度），返回 (content, latency_ms)."""
    norm_model = normalize_model_name(model)
    if not base_url.strip():
        raise ValueError("未配置 API Base URL")
    if not norm_model:
        raise ValueError("未配置模型名称 (api_model)")

    effort = str(reasoning_effort or "").strip().lower()
    clean_key = _sanitize_api_key(api_key)
    eff_max_tokens = max_tokens if max_tokens is not None else _recommended_max_tokens(effort, is_test=False)
    eff_timeout = max(timeout_sec, 90 if effort in ("high", "xhigh", "max") else timeout_sec)
    t0 = time.perf_counter()
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "MemScope/1.0",
    }

    if provider == "anthropic":
        endpoint = _normalize_anthropic_endpoint(base_url)
        if clean_key:
            headers["x-api-key"] = clean_key
        headers["anthropic-version"] = "2023-06-01"
        payload: dict[str, Any] = {
            "model": norm_model,
            "max_tokens": eff_max_tokens,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
            "temperature": 0.2,
        }
        if effort and effort != "none":
            payload["output_config"] = {"effort": effort}
    else:
        endpoint = _normalize_openai_endpoint(base_url)
        if clean_key:
            headers["Authorization"] = f"Bearer {clean_key}"
        payload = {
            "model": norm_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.2,
            "max_tokens": eff_max_tokens,
        }
        if effort:
            payload["reasoning_effort"] = effort

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    try:
        with _urlopen_smart(req, timeout=eff_timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")[:450]
        except Exception:
            pass
        raise RuntimeError(f"API HTTP {exc.code}: {err_body or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"无法连接外部 API ({endpoint}): {exc.reason}") from exc

    latency_ms = int((time.perf_counter() - t0) * 1000)
    data = json.loads(raw)

    if provider == "anthropic":
        blocks = data.get("content") or []
        texts = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
        content = "\n".join(t for t in texts if t).strip()
    else:
        choices = data.get("choices") or []
        if not choices:
            raise RuntimeError(f"API 返回格式异常，缺少 choices: {raw[:300]}")
        msg = choices[0].get("message") or {}
        content = _strip_think_blocks(str(msg.get("content") or ""))
        if not content:
            if msg.get("reasoning_content"):
                raise ReasoningExhaustedError(
                    f"模型在 effort={effort or 'default'} 思考阶段耗尽了 token 预算，正文为空"
                )
            raise RuntimeError("外部模型返回了空内容")

    if not content:
        raise RuntimeError("外部模型返回了空内容")
    return content, latency_ms


class ExternalAIDetector:
    """外部大模型巡检调度器（支持中文诊断、安全清理工具执行、异常触发 + 定期定时巡检清理闭环）."""

    def __init__(
        self,
        config_store: ConfigStore,
        storage: MemoryStorage,
        *,
        get_processes_fn: Callable[[], list[dict[str, Any]]] | None = None,
        refresh_snapshot_fn: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self.config_store = config_store
        self.storage = storage
        self._get_processes_fn = get_processes_fn
        self._refresh_snapshot_fn = refresh_snapshot_fn
        self._lock = threading.Lock()
        self._cleanup_lock = threading.Lock()
        self._in_flight = False
        self._last_auto_ts = 0.0
        self._last_auto_signature = ""
        self._last_patrol_ts = time.time()  # 启动时刻作为首个定时周期起点，避免刚开就立刻烧一次
        self._last_auto_cleanup_ts = 0.0
        self._last_cleanup_summary = ""
        self._last_error = ""

    def set_runtime_hooks(
        self,
        get_processes_fn: Callable[[], list[dict[str, Any]]],
        refresh_snapshot_fn: Callable[[], dict[str, Any]],
    ) -> None:
        self._get_processes_fn = get_processes_fn
        self._refresh_snapshot_fn = refresh_snapshot_fn

    def status(self) -> dict[str, Any]:
        cfg = self.config_store.get_internal()
        now = time.time()
        with self._lock:
            in_flight = self._in_flight
            last_auto_ts = self._last_auto_ts
            last_patrol_ts = self._last_patrol_ts
            last_cleanup_summary = self._last_cleanup_summary
            last_error = self._last_error
        cooldown = int(cfg.get("ai_cooldown_sec", 300))
        remain = max(0, int(cooldown - (now - last_auto_ts))) if last_auto_ts else 0
        patrol_enabled = bool(cfg.get("scheduled_patrol_enabled", False))
        patrol_min = max(1, int(cfg.get("patrol_interval_min", 15)))
        next_patrol = max(0, int(patrol_min * 60 - (now - last_patrol_ts))) if patrol_enabled else 0
        return {
            "in_flight": in_flight,
            "configured": bool(cfg.get("effective_api_key")) or _is_keyless_local_endpoint(str(cfg.get("api_base_url", ""))),
            "auto_ai_enabled": bool(cfg.get("auto_ai_enabled", False)),
            "scheduled_patrol_enabled": patrol_enabled,
            "patrol_interval_min": patrol_min,
            "next_patrol_in_sec": next_patrol,
            "auto_cleanup_enabled": bool(cfg.get("auto_cleanup_enabled", False)),
            "auto_cleanup_min_ram_pct": float(cfg.get("auto_cleanup_min_ram_pct", 75.0)),
            "last_cleanup_summary": last_cleanup_summary,
            "model": normalize_model_name(str(cfg.get("api_model", ""))),
            "reasoning_effort": str(cfg.get("api_reasoning_effort", "")),
            "provider": str(cfg.get("api_provider", "openai_compatible")),
            "cooldown_remaining_sec": remain,
            "last_error": last_error,
        }

    def _can_call_api(self, cfg: dict[str, Any]) -> bool:
        base_url = str(cfg.get("api_base_url", ""))
        return bool(cfg.get("effective_api_key")) or _is_keyless_local_endpoint(base_url)

    def _should_auto_cleanup(self, analysis: dict[str, Any], cfg: dict[str, Any], trigger_type: str) -> bool:
        if not cfg.get("auto_cleanup_enabled", False):
            return False
        if trigger_type == "manual":
            return True
        now = time.time()
        cooldown = int(cfg.get("auto_cleanup_cooldown_sec", 300))
        with self._lock:
            if self._last_auto_cleanup_ts and (now - self._last_auto_cleanup_ts < cooldown):
                return False
        # 仅当真正达到内存压力水位时才自动执行清理，避免 50% 空闲时反复瘦身
        sys_mem = analysis["system"]
        min_ram_pct = float(cfg.get("auto_cleanup_min_ram_pct", 78.0))
        commit_thresh = float(cfg.get("alert_commit_pct", 85.0))
        return (
            float(sys_mem["memory_load_pct"]) >= min_ram_pct
            or float(sys_mem["commit_pct"]) >= commit_thresh
        )

    def maybe_trigger_auto(
        self,
        analysis: dict[str, Any],
        alerts: list[dict[str, Any]],
    ) -> bool:
        """双轨后台触发：1) 定期定时模型巡检；2) 本地哨兵异常即时触发（受冷却与并发闸门保护）."""
        cfg = self.config_store.get_internal()
        if not self._can_call_api(cfg):
            return False

        now = time.time()
        # 轨道 1：定期定时巡检
        if cfg.get("scheduled_patrol_enabled"):
            interval_sec = max(60, int(cfg.get("patrol_interval_min", 15)) * 60)
            with self._lock:
                due_patrol = (not self._in_flight) and (now - self._last_patrol_ts >= interval_sec)
                if due_patrol:
                    self._in_flight = True
                    self._last_patrol_ts = now
            if due_patrol:
                t = threading.Thread(
                    target=self._run_worker,
                    args=(analysis, alerts, "scheduled", "这是一次定期巡检，请评估当前内存健康度并给出最稳妥的无损清理工具方案。"),
                    name="memscope-ai-patrol",
                    daemon=True,
                )
                t.start()
                return True

        # 轨道 2：本地哨兵异常触发
        if not cfg.get("auto_ai_enabled"):
            return False
        important = [a for a in alerts if a["severity"] in ("critical", "warning")]
        if not important:
            return False

        cooldown = int(cfg.get("ai_cooldown_sec", 300))
        sig = "|".join(sorted(a["code"] for a in important))

        with self._lock:
            if self._in_flight:
                return False
            has_new_critical = any(a["severity"] == "critical" for a in important) and sig != self._last_auto_signature
            if self._last_auto_ts and (now - self._last_auto_ts < cooldown) and not has_new_critical:
                return False
            self._in_flight = True
            self._last_auto_ts = now
            self._last_auto_signature = sig

        t = threading.Thread(
            target=self._run_worker,
            args=(analysis, alerts, "auto", ""),
            name="memscope-ai-auto",
            daemon=True,
        )
        t.start()
        return True

    def trigger_manual(
        self,
        analysis: dict[str, Any],
        alerts: list[dict[str, Any]],
        question: str = "",
        auto_execute_safe: bool = False,
    ) -> dict[str, Any]:
        """用户手动点击诊断、追问或一键智能检测并清理."""
        with self._lock:
            if self._in_flight:
                return {"ok": False, "error": "当前已有一次 AI 诊断正在请求中，请稍候几秒"}
            self._in_flight = True
            self._last_patrol_ts = time.time()
        return self._run_worker(analysis, alerts, "manual", question, force_exec_safe=auto_execute_safe)

    def _call_with_fallback(
        self,
        *,
        cfg: dict[str, Any],
        model: str,
        effort: str,
        sys_prompt: str,
        usr_prompt: str,
    ) -> tuple[str, int, str]:
        """调用外部模型；若因高 effort 思考耗尽 token 导致正文为空，自动降级为 medium 重试一次."""
        try:
            content, latency = call_external_llm(
                provider=str(cfg.get("api_provider", "openai_compatible")),
                base_url=str(cfg.get("api_base_url", "")),
                api_key=str(cfg.get("effective_api_key", "")),
                model=model,
                reasoning_effort=effort,
                system_prompt=sys_prompt,
                user_prompt=usr_prompt,
                timeout_sec=int(cfg.get("ai_timeout_sec", 45)),
                max_tokens=_recommended_max_tokens(effort, is_test=False),
            )
            return content, latency, effort
        except ReasoningExhaustedError:
            fallback_effort = "medium" if effort in ("high", "xhigh", "max") else ""
            content, latency = call_external_llm(
                provider=str(cfg.get("api_provider", "openai_compatible")),
                base_url=str(cfg.get("api_base_url", "")),
                api_key=str(cfg.get("effective_api_key", "")),
                model=model,
                reasoning_effort=fallback_effort,
                system_prompt=sys_prompt,
                user_prompt=usr_prompt,
                timeout_sec=int(cfg.get("ai_timeout_sec", 45)),
                max_tokens=4096,
            )
            return content, latency, fallback_effort

    def _run_worker(
        self,
        analysis: dict[str, Any],
        alerts: list[dict[str, Any]],
        trigger_type: str,
        question: str,
        force_exec_safe: bool = False,
    ) -> dict[str, Any]:
        cfg = self.config_store.get_internal()
        model = normalize_model_name(str(cfg.get("api_model", "")))
        effort = str(cfg.get("api_reasoning_effort", "")).strip().lower()
        model_label = f"{model} ({effort})" if effort else model
        try:
            history = self.storage.get_history(minutes=15, max_points=30)
            sys_prompt, usr_prompt = build_diagnostic_prompt(analysis, alerts, history, question)
            raw_content, latency_ms, used_effort = self._call_with_fallback(
                cfg=cfg,
                model=model,
                effort=effort,
                sys_prompt=sys_prompt,
                usr_prompt=usr_prompt,
            )
            used_label = f"{model} ({used_effort})" if used_effort else model
            is_admin = bool(analysis["system"].get("is_admin", False))
            clean_md, severity, summary_zh, plan_obj = parse_model_response(
                raw_content, alerts, is_admin=is_admin
            )
            report = self.storage.save_ai_report(
                trigger_type=trigger_type,
                severity=severity,
                model=used_label,
                question=question,
                summary=summary_zh,
                analysis_md=clean_md,
                alerts=alerts,
                plan=plan_obj,
                executions=[],
                latency_ms=latency_ms,
                status="ok",
            )
            with self._lock:
                self._last_error = ""

            # 只要开启了「方案免批自动执行」（或手动显式勾选），模型产出无损安全方案后立即自动执行，无需人工批准
            auto_exec_result: dict[str, Any] | None = None
            safe_actions = [
                a for a in plan_obj.get("actions", [])
                if a.get("risk") == "safe" and not a.get("requires_admin")
            ]
            should_run = bool(safe_actions) and (
                force_exec_safe or self._should_auto_cleanup(analysis, cfg, trigger_type)
            )
            if should_run:
                mode = "auto"
                auto_exec_result = self.execute_report_plan(report["id"], action_index=None, mode=mode)
                if auto_exec_result.get("report"):
                    report = auto_exec_result["report"]

            return {"ok": True, "report": report, "auto_execution": auto_exec_result}
        except Exception as exc:
            err_msg = str(exc)
            with self._lock:
                self._last_error = err_msg
            report = self.storage.save_ai_report(
                trigger_type=trigger_type,
                severity="warning",
                model=model_label or "unconfigured",
                question=question,
                summary=f"外部 API 请求失败: {err_msg[:90]}",
                analysis_md=f"**调用失败**：{err_msg}\n\n请点击右上角“API 配置”检查 Base URL、API Key、模型名（Magpie 路由组请填 `group/ember`）与 Effort 设置，或点击“测试连接”。",
                alerts=alerts,
                plan={"plan_title": "", "actions": []},
                executions=[],
                latency_ms=0,
                status="error",
            )
            return {"ok": False, "error": err_msg, "report": report}
        finally:
            with self._lock:
                self._in_flight = False

    def execute_report_plan(
        self,
        report_id: int,
        action_index: int | None = None,
        mode: str = "manual",
    ) -> dict[str, Any]:
        """按白名单安全执行模型诊断报告中的无损内存清理工具，并实测前后释放量."""
        report = self.storage.get_ai_report(report_id)
        if not report:
            return {"ok": False, "error": f"未找到诊断报告 #{report_id}"}

        actions = list((report.get("plan") or {}).get("actions") or [])
        if not actions:
            return {"ok": False, "error": "该报告没有可执行的工具动作", "report": report}

        if action_index is not None:
            targets = [a for a in actions if int(a.get("index", -1)) == int(action_index)]
            if not targets:
                return {"ok": False, "error": f"未找到编号为 {action_index} 的方案动作", "report": report}
        else:
            # 批量执行只跑无损 safe 动作，绝不自动杀进程
            targets = [a for a in actions if a.get("risk") == "safe"]
            if not targets:
                return {"ok": False, "error": "方案中没有可自动执行的无损安全动作（仅含人工确认建议）", "report": report}

        with self._cleanup_lock:
            before_snap = self._refresh_snapshot_fn() if self._refresh_snapshot_fn else None
            before_used = int(before_snap["reconciliation"]["used_phys_bytes"]) if before_snap else 0
            before_vmmem = int(before_snap["reconciliation"]["vmmem_private_ws_bytes"]) if before_snap else 0
            raw_procs = self._get_processes_fn() if self._get_processes_fn else []
            cfg_cur = self.config_store.get_internal()
            tctx = detect_training_workload(
                str(cfg_cur.get("kiri_warmup_watch_dir", "")),
                processes=raw_procs,
                mode=str(cfg_cur.get("training_safe_mode", "auto")),
            )

            step_results: list[dict[str, Any]] = []
            for act in targets:
                tool = str(act.get("tool", ""))
                args = act.get("args") or {}
                if tool not in SAFE_AUTO_TOOLS:
                    step_results.append({
                        "index": act.get("index"),
                        "tool": tool,
                        "label": act.get("label", tool),
                        "ok": False,
                        "skipped": True,
                        "message": "该建议属于高风险人工确认项，请核实后在下方进程明细表中手动操作",
                    })
                    continue

                if tool == "trim_group_working_set":
                    gk = str(args.get("group_key", "")).lower().strip()
                    if tctx["training_active"] and gk not in DESKTOP_ONLY_TRIM_ALLOWLIST:
                        res = {
                            "ok": False,
                            "message": f"训练保护模式已拦截：仅允许瘦身纯桌面白名单进程，禁止触碰 {gk}",
                        }
                    else:
                        res = trim_group_working_sets(raw_procs, gk)
                elif tool == "trim_all_idle_working_sets":
                    res = trim_all_safe_working_sets(
                        raw_procs,
                        min_mb=float(args.get("min_mb", 50)),
                        protect_foreground=True,
                        allowlist_only=DESKTOP_ONLY_TRIM_ALLOWLIST if tctx["training_active"] else None,
                    )
                elif tool == "drop_wsl_page_cache":
                    if tctx["training_active"]:
                        res = {
                            "ok": False,
                            "message": f"训练保护模式已硬拦截：训练/Kiri 运行期严禁执行 drop_wsl_page_cache（{'; '.join(tctx['reasons'][:2])}）",
                        }
                    elif tctx["kiri_warmup_active"]:
                        res = {
                            "ok": False,
                            "message": f"检测到 Kiri 冷启预热标记 ({tctx['kiri_warmup_file']})，暂缓清 WSL 缓存",
                        }
                    elif mode == "auto" and not cfg_cur.get("allow_auto_wsl_drop_caches", False):
                        res = {
                            "ok": False,
                            "message": "自动模式默认禁清 WSL 缓存（如需清理请确认无训练后手动点击“回收 Linux 缓存”）",
                        }
                    else:
                        res = drop_wsl_page_cache(timeout=6.0)
                elif tool == "purge_standby_cache":
                    if tctx["training_active"]:
                        res = {"ok": False, "message": "训练保护模式跳过清理 Standby 缓存，保持热文件缓存稳定"}
                    else:
                        res = purge_standby_list()
                else:
                    res = {"ok": False, "message": f"不支持的工具: {tool}"}

                step_results.append({
                    "index": act.get("index"),
                    "tool": tool,
                    "label": act.get("label", tool),
                    "args": args,
                    "ok": bool(res.get("ok")),
                    "message": str(res.get("message", "")),
                })

            time.sleep(0.35)
            after_snap = self._refresh_snapshot_fn() if self._refresh_snapshot_fn else None
            after_used = int(after_snap["reconciliation"]["used_phys_bytes"]) if after_snap else before_used
            after_vmmem = int(after_snap["reconciliation"]["vmmem_private_ws_bytes"]) if after_snap else before_vmmem
            reclaimed_bytes = before_used - after_used
            vmmem_reclaimed = before_vmmem - after_vmmem

            ok_count = sum(1 for r in step_results if r.get("ok"))
            summary_line = (
                f"{'自动' if mode == 'auto' else '手动'}执行 {ok_count}/{len(step_results)} 项安全清理："
                f"物理已用 {fmt_gb(before_used)} -> {fmt_gb(after_used)}"
                + (f"（净释放 {fmt_gb(reclaimed_bytes)}）" if reclaimed_bytes > 0 else "（水位保持稳定/已转为可回收页）")
            )

            exec_entry = {
                "executed_at": time.time(),
                "mode": mode,
                "before_used_bytes": before_used,
                "after_used_bytes": after_used,
                "reclaimed_bytes": reclaimed_bytes,
                "vmmem_reclaimed_bytes": vmmem_reclaimed,
                "summary": summary_line,
                "steps": step_results,
            }
            existing_execs = list(report.get("executions") or [])
            existing_execs.append(exec_entry)
            updated_report = self.storage.update_ai_report_executions(report_id, existing_execs) or report

            with self._lock:
                if mode == "auto":
                    self._last_auto_cleanup_ts = time.time()
                self._last_cleanup_summary = summary_line

            return {
                "ok": ok_count > 0,
                "summary": summary_line,
                "execution": exec_entry,
                "report": updated_report,
            }

    def list_models(self, override_cfg: dict[str, Any] | None = None) -> dict[str, Any]:
        cfg = self.config_store.get_internal()
        if override_cfg:
            base_url = str(override_cfg.get("api_base_url") or cfg["api_base_url"])
            raw_key = str(override_cfg.get("api_key") or "").strip()
            api_key = raw_key if raw_key else str(cfg["effective_api_key"])
        else:
            base_url = str(cfg["api_base_url"])
            api_key = str(cfg["effective_api_key"])
        try:
            res = fetch_available_models(base_url=base_url, api_key=api_key, timeout_sec=12)
            return {
                "ok": True,
                "endpoint": res["endpoint"],
                "groups": res["groups"],
                "models": res["models"],
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc), "groups": [], "models": []}

    def test_connection(self, override_cfg: dict[str, Any] | None = None) -> dict[str, Any]:
        cfg = self.config_store.get_internal()
        if override_cfg:
            provider = str(override_cfg.get("api_provider") or cfg["api_provider"])
            base_url = str(override_cfg.get("api_base_url") or cfg["api_base_url"])
            model = normalize_model_name(str(override_cfg.get("api_model") or cfg["api_model"]))
            effort = str(
                override_cfg.get("api_reasoning_effort")
                if "api_reasoning_effort" in override_cfg
                else cfg.get("api_reasoning_effort", "")
            ).strip().lower()
            raw_key = str(override_cfg.get("api_key") or "").strip()
            api_key = raw_key if raw_key else str(cfg["effective_api_key"])
        else:
            provider = str(cfg["api_provider"])
            base_url = str(cfg["api_base_url"])
            model = normalize_model_name(str(cfg["api_model"]))
            effort = str(cfg.get("api_reasoning_effort", "")).strip().lower()
            api_key = str(cfg["effective_api_key"])

        try:
            reply, latency_ms = call_external_llm(
                provider=provider,
                base_url=base_url,
                api_key=api_key,
                model=model,
                reasoning_effort=effort,
                system_prompt="你是一个连接测试助手。",
                user_prompt="请仅回复：OK",
                timeout_sec=45,
                max_tokens=_recommended_max_tokens(effort, is_test=True),
            )
            return {
                "ok": True,
                "latency_ms": latency_ms,
                "reply": reply[:60],
                "model": model,
                "reasoning_effort": effort,
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc), "model": model, "reasoning_effort": effort}
