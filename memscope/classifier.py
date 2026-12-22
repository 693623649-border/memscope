"""内存用途语义归类与 100% 物理内存/提交内存对账引擎."""

from __future__ import annotations

from typing import Any

# 用途分类定义（精密仪器语义色板）
CATEGORIES: list[dict[str, str]] = [
    {
        "id": "vm_wsl",
        "label": "虚拟机 / WSL / 模拟器",
        "short": "虚拟化/WSL",
        "color": "#D98A2B",
        "desc": "WSL2、Docker、安卓模拟器及 Hyper-V / VMware / VirtualBox",
    },
    {
        "id": "browser",
        "label": "浏览器与 WebView",
        "short": "浏览器",
        "color": "#3B9ED8",
        "desc": "Chrome、Edge、Firefox、WebView2 及 Electron/CEF 渲染内核",
    },
    {
        "id": "ai_dev",
        "label": "AI 工具与开发环境",
        "short": "AI / 开发",
        "color": "#2AA89B",
        "desc": "IDE、Python/Node/Rust/Java 运行时、AI Agent、本地模型服务",
    },
    {
        "id": "system",
        "label": "Windows 系统与安全",
        "short": "系统/安全",
        "color": "#7B8CA3",
        "desc": "系统服务宿主、Defender 杀毒、桌面窗口管理器与安全组件",
    },
    {
        "id": "comm_office",
        "label": "办公与即时通讯",
        "short": "办公/通讯",
        "color": "#6E7CD8",
        "desc": "微信、QQ、飞书、钉钉、Slack、Discord、Office、WPS、Notion",
    },
    {
        "id": "media_game",
        "label": "影音创作与游戏",
        "short": "影音/游戏",
        "color": "#D66579",
        "desc": "Steam、游戏本体、剪辑/设计软件、音视频播放器与录屏工具",
    },
    {
        "id": "other",
        "label": "其他桌面与应用",
        "short": "其他应用",
        "color": "#556478",
        "desc": "未归入上述核心类别的普通用户态应用程序与后台工具",
    },
]

CATEGORY_MAP: dict[str, dict[str, str]] = {c["id"]: c for c in CATEGORIES}

# 精确进程名/前缀/关键字匹配表
_VM_WSL_EXACT = {
    "vmmemwsl", "vmmem", "wslservice.exe", "wslhost.exe", "wsl.exe",
    "docker desktop.exe", "com.docker.backend.exe", "com.docker.build.exe",
    "dockerd.exe", "vmwp.exe", "vmcompute.exe", "vmware-vmx.exe",
    "virtualboxvm.exe", "vboxheadless.exe", "qemu-system-x86_64.exe",
    "mumunxdevice.exe", "mumunxmain.exe", "mumuvmmheadless.exe", "nemud.exe",
    "dnplayer.exe", "ldvboxheadless.exe", "hd-player.exe", "bluestacks.exe",
}
_VM_WSL_KEYWORDS = ("mumu", "vbox", "vmware", "hyperv", "wsl", "docker", "qemu", "bluestacks", "nox")

_BROWSER_EXACT = {
    "chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe",
    "brave.exe", "opera.exe", "vivaldi.exe", "arc.exe", "cefviewwing.exe",
    "qtwebengineprocess.exe", "webviewhost.exe",
}
_BROWSER_KEYWORDS = ("webview", "cefsharp", "cefview", "browser", "chromium")

_AI_DEV_EXACT = {
    "lody.exe", "magpie.exe", "agy.exe", "codex.exe", "claude.exe", "ollama.exe",
    "ollama_llama_server.exe", "lm studio.exe", "code.exe", "cursor.exe", "windsurf.exe",
    "antigravity.exe", "pycharm64.exe", "idea64.exe", "goland64.exe", "webstorm64.exe",
    "devenv.exe", "python.exe", "pythonw.exe", "node.exe", "bun.exe", "deno.exe",
    "git.exe", "bash.exe", "pwsh.exe", "powershell.exe", "windowsterminal.exe",
    "wt.exe", "conhost.exe", "openconsole.exe", "rustc.exe", "cargo.exe",
    "rust-analyzer.exe", "go.exe", "gopls.exe", "java.exe", "javaw.exe",
    "clangd.exe", "msbuild.exe", "vcpkg.exe", "uvicorn.exe", "nvidia-smi.exe",
}
_AI_DEV_KEYWORDS = (
    "vscode", "cursor", "jetbrains", "anaconda", "miniconda", "python",
    "node", "lody", "magpie", "ollama", "vllm", "conda", "antigravity",
)

_COMM_OFFICE_EXACT = {
    "wechat.exe", "weixin.exe", "wechatappex.exe", "qq.exe", "tim.exe",
    "feishu.exe", "lark.exe", "dingtalk.exe", "slack.exe", "discord.exe",
    "telegram.exe", "teams.exe", "ms-teams.exe", "outlook.exe",
    "winword.exe", "excel.exe", "powerpnt.exe", "onenote.exe", "wps.exe",
    "notion.exe", "obsidian.exe", "typora.exe", "zotero.exe", "thunderbird.exe",
}
_COMM_OFFICE_KEYWORDS = ("wechat", "weixin", "feishu", "lark", "dingtalk", "wps", "office", "obsidian", "notion")

_MEDIA_GAME_EXACT = {
    "steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe", "battle.net.exe",
    "obs64.exe", "spotify.exe", "cloudmusic.exe", "qqmusic.exe", "potplayermini64.exe",
    "vlc.exe", "mpv.exe", "photoshop.exe", "premiere.exe", "afterfx.exe",
    "blender.exe", "davinci resolve.exe", "jianyingpro.exe", "capcut.exe",
}
_MEDIA_GAME_KEYWORDS = ("steam", "epicgames", "riot", "genshin", "blender", "adobe", "spotify", "cloudmusic")

_SYSTEM_EXACT = {
    "system", "system idle", "registry", "memory compression", "secure system",
    "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
    "winlogon.exe", "dwm.exe", "svchost.exe", "explorer.exe", "msmpeng.exe",
    "mpdefendercoreservice.exe", "nissrv.exe", "securityhealthservice.exe",
    "searchhost.exe", "searchindexer.exe", "startmenuexperiencehost.exe",
    "shellexperiencehost.exe", "runtimebroker.exe", "sihost.exe", "ctfmon.exe",
    "taskhostw.exe", "spoolsv.exe", "audiodg.exe", "fontdrvhost.exe",
    "wudfhost.exe", "dashost.exe", "dllhost.exe", "conhost.exe", "msrdc.exe",
    "mstsc.exe", "textinputhost.exe", "widgets.exe", "phoneexperiencehost.exe",
    "applicationframehost.exe", "wmiprvse.exe", "tiworker.exe", "trustedinstaller.exe",
    "trustedinstaller", "smartscreen.exe", "sppsvc.exe", "wuauclt.exe",
    "nvcontainer.exe", "nvdisplay.container.exe", "nvidia overlay.exe",
}


def classify_process(name: str, exe_path: str = "", pid: int | None = None) -> str:
    """根据进程名与路径返回用途分类 ID."""
    if pid is not None and pid <= 4:
        return "system"
    nl = name.lower()
    pl = exe_path.lower()

    if nl in _VM_WSL_EXACT or any(k in nl for k in _VM_WSL_KEYWORDS):
        return "vm_wsl"
    if nl in _BROWSER_EXACT or any(k in nl for k in _BROWSER_KEYWORDS):
        return "browser"
    if nl in _AI_DEV_EXACT:
        return "ai_dev"
    if nl in _COMM_OFFICE_EXACT:
        return "comm_office"
    if nl in _MEDIA_GAME_EXACT:
        return "media_game"
    if nl in _SYSTEM_EXACT:
        return "system"

    # 利用可执行路径二次精准判定
    if pl:
        if any(k in pl for k in ("\\windows\\system32\\", "\\windows\\syswow64\\", "\\windowsapps\\microsoft.")):
            return "system"
        if any(k in pl for k in _VM_WSL_KEYWORDS):
            return "vm_wsl"
        if any(k in pl for k in _AI_DEV_KEYWORDS):
            return "ai_dev"
        if any(k in pl for k in _COMM_OFFICE_KEYWORDS):
            return "comm_office"
        if any(k in pl for k in _MEDIA_GAME_KEYWORDS):
            return "media_game"

    if nl.endswith("service.exe") or nl.endswith("svc.exe"):
        return "system"
    return "other"


def build_snapshot_analysis(
    sys_mem: dict[str, Any],
    processes: list[dict[str, Any]],
    wsl_info: dict[str, Any],
    group_deltas_5m: dict[str, int] | None = None,
    group_deltas_15m: dict[str, int] | None = None,
) -> dict[str, Any]:
    """构建全机物理内存 + Commit 对账视图、按用途分类汇总及同名进程分组."""
    deltas_5m = group_deltas_5m or {}
    deltas_15m = group_deltas_15m or {}

    # 1. 为每个进程打上用途标签，识别 Memory Compression 特殊系统进程
    compression_bytes = 0
    user_procs: list[dict[str, Any]] = []
    for p in processes:
        if p["pid"] == 0:
            continue
        nl = p["name_lower"]
        if nl == "memory compression":
            compression_bytes = max(p["private_ws_bytes"], p["working_set_bytes"])
        cat_id = classify_process(p["name"], p.get("exe_path", ""), p["pid"])
        enriched = dict(p)
        enriched["category"] = cat_id
        enriched["category_label"] = CATEGORY_MAP[cat_id]["short"]
        enriched["commit_gap_bytes"] = max(0, p["commit_bytes"] - p["private_ws_bytes"])
        user_procs.append(enriched)

    # 2. 按进程名（聚合多实例，如 chrome 15 个进程、lody 8 个进程）构建应用组
    app_groups_map: dict[str, dict[str, Any]] = {}
    for p in user_procs:
        key = p["name_lower"]
        grp = app_groups_map.get(key)
        if grp is None:
            grp = {
                "group_key": key,
                "name": p["name"],
                "category": p["category"],
                "category_label": p["category_label"],
                "count": 0,
                "private_ws_bytes": 0,
                "working_set_bytes": 0,
                "commit_bytes": 0,
                "commit_gap_bytes": 0,
                "paged_pool_bytes": 0,
                "nonpaged_pool_bytes": 0,
                "handles": 0,
                "threads": 0,
                "protected": p["protected"],
                "sample_exe_path": p["exe_path"],
                "pids": [],
                "children": [],
            }
            app_groups_map[key] = grp
        grp["count"] += 1
        grp["private_ws_bytes"] += p["private_ws_bytes"]
        grp["working_set_bytes"] += p["working_set_bytes"]
        grp["commit_bytes"] += p["commit_bytes"]
        grp["commit_gap_bytes"] += p["commit_gap_bytes"]
        grp["paged_pool_bytes"] += p["paged_pool_bytes"]
        grp["nonpaged_pool_bytes"] += p["nonpaged_pool_bytes"]
        grp["handles"] += p["handles"]
        grp["threads"] += p["threads"]
        grp["protected"] = grp["protected"] or p["protected"]
        if not grp["sample_exe_path"] and p["exe_path"]:
            grp["sample_exe_path"] = p["exe_path"]
        grp["pids"].append(p["pid"])
        grp["children"].append({
            "pid": p["pid"],
            "ppid": p["ppid"],
            "private_ws_bytes": p["private_ws_bytes"],
            "working_set_bytes": p["working_set_bytes"],
            "commit_bytes": p["commit_bytes"],
            "handles": p["handles"],
            "threads": p["threads"],
            "protected": p["protected"],
            "exe_path": p["exe_path"],
        })

    app_groups: list[dict[str, Any]] = []
    for key, grp in app_groups_map.items():
        grp["delta_5m_bytes"] = int(deltas_5m.get(key, 0))
        grp["delta_15m_bytes"] = int(deltas_15m.get(key, 0))
        grp["children"].sort(key=lambda x: x["private_ws_bytes"], reverse=True)
        grp["children"] = grp["children"][:25]
        app_groups.append(grp)

    app_groups.sort(key=lambda g: g["private_ws_bytes"], reverse=True)

    # 3. 按用途大类汇总
    cat_totals: dict[str, dict[str, Any]] = {}
    for c in CATEGORIES:
        cat_totals[c["id"]] = {
            "id": c["id"],
            "label": c["label"],
            "short": c["short"],
            "color": c["color"],
            "desc": c["desc"],
            "process_count": 0,
            "app_count": 0,
            "private_ws_bytes": 0,
            "working_set_bytes": 0,
            "commit_bytes": 0,
            "delta_5m_bytes": 0,
            "top_apps": [],
        }

    for grp in app_groups:
        ct = cat_totals[grp["category"]]
        ct["process_count"] += grp["count"]
        ct["app_count"] += 1
        ct["private_ws_bytes"] += grp["private_ws_bytes"]
        ct["working_set_bytes"] += grp["working_set_bytes"]
        ct["commit_bytes"] += grp["commit_bytes"]
        ct["delta_5m_bytes"] += grp["delta_5m_bytes"]
        if len(ct["top_apps"]) < 5:
            ct["top_apps"].append({
                "name": grp["name"],
                "group_key": grp["group_key"],
                "private_ws_bytes": grp["private_ws_bytes"],
                "commit_bytes": grp["commit_bytes"],
                "delta_5m_bytes": grp["delta_5m_bytes"],
                "count": grp["count"],
            })

    categories_list = sorted(
        cat_totals.values(),
        key=lambda x: x["private_ws_bytes"],
        reverse=True,
    )

    # 4. 100% 物理内存账本拆解（彻底回答“隐藏/莫名其妙消失的几 GB 去哪了”）
    total_phys = sys_mem["total_phys_bytes"]
    used_phys = sys_mem["used_phys_bytes"]
    avail_phys = sys_mem["avail_phys_bytes"]
    kernel_nonpaged = sys_mem["kernel_nonpaged_bytes"]
    kernel_paged = sys_mem["kernel_paged_bytes"]
    kernel_total = sys_mem["kernel_total_bytes"]
    standby_bytes = sys_mem["standby_bytes"]
    modified_bytes = sys_mem["modified_bytes"]

    sum_priv_ws = sum(g["private_ws_bytes"] for g in app_groups)
    sum_commit_procs = sum(g["commit_bytes"] for g in app_groups)

    # 物理已用内存中：进程独占物理页 + 内核分页/非分页池 + 其余（共享页/驱动锁定/页表/文件缓存/已修改页）
    # 注意：Memory Compression 进程本身在进程列表中已计入 sum_priv_ws，此处单独标记方便解释
    unattributed_phys = max(0, used_phys - sum_priv_ws - kernel_total)
    # 估算其中属于 Modified 与 Shared/Driver/FileCache 的部分
    modified_in_unattr = min(unattributed_phys, modified_bytes)
    shared_driver_cache_bytes = max(0, unattributed_phys - modified_in_unattr)

    # 可用物理内存中拆分 Standby 备用缓存 与 真正 Zero/Free 空闲
    if sys_mem["mem_list_available"]:
        standby_avail = min(avail_phys, standby_bytes)
        true_free_bytes = max(0, avail_phys - standby_avail)
    else:
        standby_avail = min(avail_phys, sys_mem["system_cache_bytes"])
        true_free_bytes = max(0, avail_phys - standby_avail)

    # 物理内存分段账本（总和严格等于 total_phys）
    phys_segments: list[dict[str, Any]] = []
    for ct in categories_list:
        if ct["private_ws_bytes"] > 0:
            phys_segments.append({
                "id": f"cat_{ct['id']}",
                "category_id": ct["id"],
                "label": ct["short"],
                "bytes": ct["private_ws_bytes"],
                "pct": round(ct["private_ws_bytes"] / total_phys * 100.0, 2) if total_phys else 0.0,
                "color": ct["color"],
                "group": "process",
            })

    phys_segments.extend([
        {
            "id": "kernel_nonpaged",
            "category_id": None,
            "label": "内核非分页池",
            "short_bar": "非分页池",
            "bytes": kernel_nonpaged,
            "pct": round(kernel_nonpaged / total_phys * 100.0, 2) if total_phys else 0.0,
            "color": "#D45252",
            "group": "kernel",
        },
        {
            "id": "kernel_paged",
            "category_id": None,
            "label": "内核分页池",
            "short_bar": "分页池",
            "bytes": kernel_paged,
            "pct": round(kernel_paged / total_phys * 100.0, 2) if total_phys else 0.0,
            "color": "#D97538",
            "group": "kernel",
        },
        {
            "id": "shared_driver_hidden",
            "category_id": None,
            "label": "共享页/驱动锁定/页表与缓存",
            "short_bar": "共享/隐藏",
            "bytes": shared_driver_cache_bytes + modified_in_unattr,
            "pct": round((shared_driver_cache_bytes + modified_in_unattr) / total_phys * 100.0, 2)
            if total_phys
            else 0.0,
            "color": "#8B63C7",
            "group": "hidden",
        },
        {
            "id": "standby_cache",
            "category_id": None,
            "label": "备用文件缓存 (Standby)",
            "short_bar": "Standby 缓存",
            "bytes": standby_avail,
            "pct": round(standby_avail / total_phys * 100.0, 2) if total_phys else 0.0,
            "color": "#334155",
            "group": "available",
        },
        {
            "id": "true_free",
            "category_id": None,
            "label": "完全空闲 (Zero/Free)",
            "short_bar": "空闲",
            "bytes": true_free_bytes,
            "pct": round(true_free_bytes / total_phys * 100.0, 2) if total_phys else 0.0,
            "color": "#1E293B",
            "group": "available",
        },
    ])

    vmmem_grp = app_groups_map.get("vmmemwsl") or app_groups_map.get("vmmem")
    vmmem_ws = vmmem_grp["private_ws_bytes"] if vmmem_grp else 0

    reconciliation = {
        "total_phys_bytes": total_phys,
        "used_phys_bytes": used_phys,
        "avail_phys_bytes": avail_phys,
        "process_private_ws_sum_bytes": sum_priv_ws,
        "kernel_total_bytes": kernel_total,
        "kernel_nonpaged_bytes": kernel_nonpaged,
        "kernel_paged_bytes": kernel_paged,
        "memory_compression_bytes": compression_bytes,
        "hidden_shared_driver_bytes": shared_driver_cache_bytes + modified_in_unattr,
        "modified_bytes": modified_bytes,
        "standby_bytes": standby_avail,
        "true_free_bytes": true_free_bytes,
        "system_cache_bytes": sys_mem["system_cache_bytes"],
        "commit_total_bytes": sys_mem["commit_total_bytes"],
        "commit_limit_bytes": sys_mem["commit_limit_bytes"],
        "commit_procs_sum_bytes": sum_commit_procs,
        "commit_kernel_other_bytes": max(0, sys_mem["commit_total_bytes"] - sum_commit_procs),
        "vmmem_private_ws_bytes": vmmem_ws,
    }

    # Top 增长嫌疑（5 分钟增量 > 20 MB）
    top_growers = [
        {
            "name": g["name"],
            "group_key": g["group_key"],
            "category_label": g["category_label"],
            "delta_5m_bytes": g["delta_5m_bytes"],
            "private_ws_bytes": g["private_ws_bytes"],
            "commit_bytes": g["commit_bytes"],
        }
        for g in sorted(app_groups, key=lambda x: x["delta_5m_bytes"], reverse=True)
        if g["delta_5m_bytes"] >= 20 * 1024 * 1024
    ][:8]

    # Top 提交膨胀（Commit - PrivateWS 差值 > 512 MB）
    top_commit_gaps = [
        {
            "name": g["name"],
            "group_key": g["group_key"],
            "category_label": g["category_label"],
            "private_ws_bytes": g["private_ws_bytes"],
            "commit_bytes": g["commit_bytes"],
            "commit_gap_bytes": g["commit_gap_bytes"],
        }
        for g in sorted(app_groups, key=lambda x: x["commit_gap_bytes"], reverse=True)
        if g["commit_gap_bytes"] >= 512 * 1024 * 1024
    ][:8]

    return {
        "system": sys_mem,
        "reconciliation": reconciliation,
        "phys_segments": phys_segments,
        "categories": categories_list,
        "app_groups": app_groups,
        "top_growers": top_growers,
        "top_commit_gaps": top_commit_gaps,
        "wsl": wsl_info,
    }
