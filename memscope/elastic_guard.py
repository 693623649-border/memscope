"""G21 主动内存弹性护航守护（零 API 延迟本地分级无损自愈 + 主动抢救接口 + 硬大户归因）."""

from __future__ import annotations

from pathlib import Path
import threading
import time
from typing import Any, Callable

from .config import ConfigStore
from .storage import MemoryStorage
from .win32_mem import (
    drop_wsl_page_cache,
    is_admin,
    purge_standby_list,
    trim_all_safe_working_sets,
)

GIB = 1024 ** 3
MIB = 1024 ** 2


def _fmt_gib(b: int) -> str:
    return f"{b / GIB:.2f} GiB"


def is_kiri_warmup_active(watch_dir: str, max_age_sec: float = 600.0) -> tuple[bool, str]:
    """检测 Kiri 容器是否处于冷启预热期（harbor 规则：预热期内禁止清 WSL 页缓存）."""
    if not watch_dir:
        return False, ""
    root = Path(watch_dir)
    if not root.exists():
        return False, ""
    now = time.time()
    try:
        # 仅浅扫描 runs 下两层，避免深遍历阻塞采集线程
        for pat in ("kiri-restart-*.json", "*/kiri-restart-*.json", "*/*/kiri-restart-*.json"):
            for fp in root.glob(pat):
                try:
                    age = now - fp.stat().st_mtime
                    if 0 <= age <= max_age_sec:
                        return True, str(fp)
                except OSError:
                    continue
    except Exception:
        return False, ""
    return False, ""


def identify_hard_blockers(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """识别无法仅靠无损缓存清理消除的硬占用元凶（模拟器、大量未归档会话、Kiri 匿名内存等）."""
    blockers: list[dict[str, Any]] = []
    rec = snapshot["reconciliation"]
    wsl = snapshot.get("wsl") or {}
    groups = snapshot.get("app_groups") or []

    for g in groups:
        name = g["name"]
        gk = g["group_key"]
        priv_ws = int(g["private_ws_bytes"])
        commit = int(g["commit_bytes"])
        gap = int(g.get("commit_gap_bytes", 0))
        cnt = int(g.get("count", 1))

        # 1. 模拟器/虚拟机巨额 Commit 预留
        if gap >= int(3.0 * GIB) or (g.get("category") == "vm_wsl" and gk not in ("vmmemwsl", "vmmem") and commit >= int(4.0 * GIB)):
            blockers.append({
                "kind": "commit_hog",
                "group_key": gk,
                "name": name,
                "metric": f"Commit {_fmt_gib(commit)} / 独占 {_fmt_gib(priv_ws)}",
                "advice": f"关闭闲置的 {name} 可直接释放约 {_fmt_gib(commit)} Commit 额度与 {_fmt_gib(priv_ws)} 物理内存",
                "severity": "critical" if commit >= int(8.0 * GIB) else "warning",
            })

        # 2. Agent/Lody/Node/Codex 多会话堆积（对应日志 L4190 归档 62 会话释放 7.9 GiB 场景）
        if gk in ("lody.exe", "node.exe", "codex.exe", "agy.exe", "msedgewebview2.exe") and (
            priv_ws >= int(1.8 * GIB) or commit >= int(3.0 * GIB) or cnt >= 18
        ):
            blockers.append({
                "kind": "idle_sessions",
                "group_key": gk,
                "name": name,
                "metric": f"{cnt} 进程 · 独占 {_fmt_gib(priv_ws)} / Commit {_fmt_gib(commit)}",
                "advice": f"{name} 实例较多，建议在 Lody/编辑器中归档已完成的闲置工作会话以释放物理与 Commit",
                "severity": "warning",
            })

    # 3. WSL 匿名内存高占用（如 Kiri daemon 匿名缓冲暴涨而非页缓存）
    if wsl.get("available"):
        anon = int(wsl.get("anon_pages_bytes", 0))
        if anon >= int(4.0 * GIB):
            blockers.append({
                "kind": "wsl_anon",
                "group_key": "vmmemwsl",
                "name": "vmmemWSL (匿名内存)",
                "metric": f"Linux AnonPages {_fmt_gib(anon)}",
                "advice": "WSL 内部真实匿名内存过高（清页缓存无法释放），请核查 Kiri/Docker 容器或内部运行进程",
                "severity": "critical",
            })

    # 4. 页面文件上限偏小提醒（CommitLimit < 60 GiB 且 Commit 已占 > 70%）
    commit_limit = int(rec.get("commit_limit_bytes", 0))
    commit_total = int(rec.get("commit_total_bytes", 0))
    if commit_limit < int(56 * GIB) and commit_limit > 0 and (commit_total / commit_limit) >= 0.65:
        blockers.append({
            "kind": "low_pagefile_limit",
            "group_key": "",
            "name": "Windows 提交上限偏低",
            "metric": f"CommitLimit {_fmt_gib(commit_limit)}",
            "advice": "当前页面文件上限偏小，易导致物理宽裕却卡 Commit 20 GiB 门禁；建议运行 scripts/expand_pagefile.ps1 扩容至 48 GiB",
            "severity": "info",
        })

    # 去重保序最多返回 5 条
    seen: set[str] = set()
    uniq: list[dict[str, Any]] = []
    for b in blockers:
        sig = f"{b['kind']}:{b['group_key']}"
        if sig in seen:
            continue
        seen.add(sig)
        uniq.append(b)
    return uniq[:5]


def evaluate_g21_status(snapshot: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    """实时评估 Harbor G21 三线内存余量与护航等级."""
    rec = snapshot["reconciliation"]
    wsl = snapshot.get("wsl") or {}

    win_avail_bytes = int(rec["avail_phys_bytes"])
    commit_avail_bytes = max(0, int(rec["commit_limit_bytes"]) - int(rec["commit_total_bytes"]))
    wsl_running = bool(wsl.get("running", False))
    wsl_available_ok = bool(wsl.get("available", False))
    wsl_avail_bytes = int(wsl.get("mem_available_bytes", 0)) if wsl_available_ok else 0
    wsl_cache_bytes = (
        int(wsl.get("buffers_bytes", 0)) + int(wsl.get("cached_bytes", 0))
        if wsl_available_ok
        else 0
    )

    min_win_gib = float(cfg.get("g21_min_win_gib", 8.0))
    min_commit_gib = float(cfg.get("g21_min_commit_gib", 20.0))
    min_wsl_gib = float(cfg.get("g21_min_wsl_gib", 14.0))
    l1_win_gib = float(cfg.get("guard_l1_win_gib", 10.5))
    l2_win_gib = float(cfg.get("guard_l2_win_gib", 9.0))
    l2_commit_gib = float(cfg.get("guard_l2_commit_gib", 22.0))
    wsl_cache_thresh_gib = float(cfg.get("guard_wsl_cache_gib", 2.0))

    win_avail_gib = round(win_avail_bytes / GIB, 2)
    commit_avail_gib = round(commit_avail_bytes / GIB, 2)
    wsl_avail_gib = round(wsl_avail_bytes / GIB, 2) if wsl_available_ok else None
    wsl_cache_gib = round(wsl_cache_bytes / GIB, 2) if wsl_available_ok else 0.0

    win_ok = win_avail_gib >= min_win_gib
    commit_ok = commit_avail_gib >= min_commit_gib
    wsl_ok = True if (not wsl_running or not wsl_available_ok) else (wsl_avail_gib >= min_wsl_gib)
    g21_pass = win_ok and commit_ok and wsl_ok

    if not g21_pass:
        state = "blocked"
        suggested_level = "L2"
    elif win_avail_gib < l2_win_gib or commit_avail_gib < l2_commit_gib:
        state = "rescue"
        suggested_level = "L2"
    elif win_avail_gib < l1_win_gib or wsl_cache_gib >= wsl_cache_thresh_gib:
        state = "warning"
        suggested_level = "L1"
    else:
        state = "healthy"
        suggested_level = "NONE"

    return {
        "g21_pass": g21_pass,
        "state": state,  # healthy | warning | rescue | blocked
        "suggested_level": suggested_level,
        "win_avail_bytes": win_avail_bytes,
        "win_avail_gib": win_avail_gib,
        "min_win_gib": min_win_gib,
        "win_ok": win_ok,
        "commit_avail_bytes": commit_avail_bytes,
        "commit_avail_gib": commit_avail_gib,
        "min_commit_gib": min_commit_gib,
        "commit_ok": commit_ok,
        "wsl_running": wsl_running,
        "wsl_probed": wsl_available_ok,
        "wsl_avail_bytes": wsl_avail_bytes,
        "wsl_avail_gib": wsl_avail_gib,
        "wsl_cache_bytes": wsl_cache_bytes,
        "wsl_cache_gib": wsl_cache_gib,
        "min_wsl_gib": min_wsl_gib,
        "wsl_ok": wsl_ok,
        "hard_blockers": identify_hard_blockers(snapshot),
    }


class ElasticMemoryGuard:
    """零 API 延迟本地分级无损自愈护航守护（L1 预防 -> L2 抢救 -> L3 硬大户定位与 AI 联动）."""

    def __init__(
        self,
        config_store: ConfigStore,
        storage: MemoryStorage,
        *,
        get_processes_fn: Callable[[], list[dict[str, Any]]] | None = None,
        refresh_snapshot_fn: Callable[[bool], dict[str, Any]] | None = None,
        on_l3_blocked_fn: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.config_store = config_store
        self.storage = storage
        self._get_processes_fn = get_processes_fn
        self._refresh_snapshot_fn = refresh_snapshot_fn
        self._on_l3_blocked_fn = on_l3_blocked_fn

        self._run_lock = threading.Lock()
        self._meta_lock = threading.Lock()
        self._in_progress = False
        self._last_l1_ts = 0.0
        self._last_l2_ts = 0.0
        self._last_event: dict[str, Any] | None = None

    def set_runtime_hooks(
        self,
        *,
        get_processes_fn: Callable[[], list[dict[str, Any]]],
        refresh_snapshot_fn: Callable[[bool], dict[str, Any]],
        on_l3_blocked_fn: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._get_processes_fn = get_processes_fn
        self._refresh_snapshot_fn = refresh_snapshot_fn
        self._on_l3_blocked_fn = on_l3_blocked_fn

    def status(self, snapshot: dict[str, Any] | None = None) -> dict[str, Any]:
        cfg = self.config_store.get_internal()
        stats = self.storage.guard_stats_24h()
        with self._meta_lock:
            in_progress = self._in_progress
            last_ev = dict(self._last_event) if self._last_event else None
            last_l1 = self._last_l1_ts
            last_l2 = self._last_l2_ts

        now = time.time()
        l1_cd = int(cfg.get("guard_l1_cooldown_sec", 90))
        l2_cd = int(cfg.get("guard_l2_cooldown_sec", 45))
        g21 = evaluate_g21_status(snapshot, cfg) if snapshot else None
        warmup_active, warmup_file = is_kiri_warmup_active(str(cfg.get("kiri_warmup_watch_dir", "")))

        return {
            "enabled": bool(cfg.get("elastic_guard_enabled", True)),
            "in_progress": in_progress,
            "kiri_warmup_active": warmup_active,
            "kiri_warmup_file": warmup_file,
            "l1_cooldown_remaining_sec": max(0, int(l1_cd - (now - last_l1))) if last_l1 else 0,
            "l2_cooldown_remaining_sec": max(0, int(l2_cd - (now - last_l2))) if last_l2 else 0,
            "count_24h": stats["count_24h"],
            "reclaimed_bytes_24h": stats["reclaimed_bytes_24h"],
            "last_event": last_ev,
            "g21": g21,
        }

    def maybe_auto_guard(self, snapshot: dict[str, Any]) -> bool:
        """由后台采样循环每次调用；仅在水位越线且过冷却期时异步拉起本地无损自愈."""
        cfg = self.config_store.get_internal()
        if not cfg.get("elastic_guard_enabled", True):
            return False

        g21 = evaluate_g21_status(snapshot, cfg)
        level = g21["suggested_level"]
        if level == "NONE":
            return False

        now = time.time()
        with self._meta_lock:
            if self._in_progress:
                return False
            if level == "L2":
                cd = int(cfg.get("guard_l2_cooldown_sec", 45))
                if self._last_l2_ts and (now - self._last_l2_ts < cd):
                    return False
                self._last_l2_ts = now
            else:
                cd = int(cfg.get("guard_l1_cooldown_sec", 90))
                if self._last_l1_ts and (now - self._last_l1_ts < cd):
                    return False
                self._last_l1_ts = now
            self._in_progress = True

        t = threading.Thread(
            target=self._run_guard_async,
            args=(level, "auto_guard"),
            name=f"memscope-guard-{level.lower()}",
            daemon=True,
        )
        t.start()
        return True

    def _run_guard_async(self, level: str, trigger_source: str) -> None:
        try:
            self._execute_guard(level=level, trigger_source=trigger_source, custom_targets=None)
        finally:
            with self._meta_lock:
                self._in_progress = False

    def ensure_headroom(
        self,
        *,
        min_win_gib: float | None = None,
        min_commit_gib: float | None = None,
        min_wsl_gib: float | None = None,
        force_reclaim: bool = False,
        trigger_source: str = "api_ensure_headroom",
    ) -> dict[str, Any]:
        """供自动化脚本（如 Harbor G21 门禁）或前端按钮调用的主动抢救接口."""
        cfg = self.config_store.get_internal()
        targets = {
            "g21_min_win_gib": float(min_win_gib) if min_win_gib is not None else float(cfg.get("g21_min_win_gib", 8.0)),
            "g21_min_commit_gib": float(min_commit_gib) if min_commit_gib is not None else float(cfg.get("g21_min_commit_gib", 20.0)),
            "g21_min_wsl_gib": float(min_wsl_gib) if min_wsl_gib is not None else float(cfg.get("g21_min_wsl_gib", 14.0)),
        }
        eval_cfg = {**cfg, **targets}

        snap = self._refresh_snapshot_fn(False) if self._refresh_snapshot_fn else None
        if snap is None:
            return {"ok": False, "ready": False, "error": "采集钩子未就绪"}

        before_g21 = evaluate_g21_status(snap, eval_cfg)
        if before_g21["g21_pass"] and not force_reclaim:
            return {
                "ok": True,
                "ready": True,
                "action_taken": False,
                "message": (
                    f"当前余量已达标（WinAvail {before_g21['win_avail_gib']:.2f} GiB / "
                    f"CommitAvail {before_g21['commit_avail_gib']:.2f} GiB），无需清理"
                ),
                "g21": before_g21,
                "reclaimed_phys_bytes": 0,
            }

        with self._meta_lock:
            self._in_progress = True
        try:
            level = "L2" if (not before_g21["g21_pass"] or force_reclaim) else "L1"
            return self._execute_guard(
                level=level,
                trigger_source=trigger_source,
                custom_targets=eval_cfg,
            )
        finally:
            with self._meta_lock:
                self._in_progress = False

    def _execute_guard(
        self,
        *,
        level: str,
        trigger_source: str,
        custom_targets: dict[str, Any] | None,
    ) -> dict[str, Any]:
        if not self._run_lock.acquire(timeout=15.0):
            return {"ok": False, "ready": False, "error": "弹性护航锁忙，已有抢救在途"}
        try:
            cfg = custom_targets or self.config_store.get_internal()
            # L2 或手动主动抢救前，先强制刷新一次 WSL 状态（仅在 vmmemWSL 存活时，不误唤醒）
            before_snap = self._refresh_snapshot_fn(True) if self._refresh_snapshot_fn else None
            if before_snap is None:
                return {"ok": False, "ready": False, "error": "无法采集当前内存快照"}

            before_g21 = evaluate_g21_status(before_snap, cfg)
            before_win = before_g21["win_avail_bytes"]
            before_commit = before_g21["commit_avail_bytes"]
            raw_procs = self._get_processes_fn() if self._get_processes_fn else []
            steps: list[dict[str, Any]] = []

            # 步骤 1：WSL2 无损页缓存回收（避让 Kiri 预热期，绝不执行 wsl --shutdown）
            if before_g21["wsl_running"]:
                warmup_active, warmup_file = is_kiri_warmup_active(str(cfg.get("kiri_warmup_watch_dir", "")))
                if warmup_active:
                    steps.append({
                        "tool": "drop_wsl_page_cache",
                        "ok": False,
                        "skipped": True,
                        "message": f"检测到 Kiri 预热标记 ({Path(warmup_file).name})，按安全基线跳过清 WSL 缓存",
                    })
                elif (before_g21["wsl_cache_bytes"] >= int(0.8 * GIB)) or level == "L2":
                    r_wsl = drop_wsl_page_cache(timeout=6.0)
                    steps.append({
                        "tool": "drop_wsl_page_cache",
                        "ok": bool(r_wsl.get("ok")),
                        "message": str(r_wsl.get("message", "")),
                    })

            # 步骤 2：无损裁剪非前台、非受保护后台应用冷工作集
            min_mb = 25.0 if level == "L2" else 45.0
            r_trim = trim_all_safe_working_sets(raw_procs, min_mb=min_mb, protect_foreground=True)
            steps.append({
                "tool": "trim_all_idle_working_sets",
                "ok": bool(r_trim.get("ok")),
                "message": str(r_trim.get("message", "")),
            })

            # 步骤 3：L2 抢救级且处于管理员模式时，清理 Standby 备用缓存
            if level == "L2" and is_admin():
                r_sb = purge_standby_list()
                steps.append({
                    "tool": "purge_standby_cache",
                    "ok": bool(r_sb.get("ok")),
                    "message": str(r_sb.get("message", "")),
                })

            time.sleep(0.4)
            after_snap = self._refresh_snapshot_fn(True) if self._refresh_snapshot_fn else before_snap
            after_g21 = evaluate_g21_status(after_snap, cfg)
            after_win = after_g21["win_avail_bytes"]
            after_commit = after_g21["commit_avail_bytes"]
            reclaimed_phys = after_win - before_win
            blockers = after_g21["hard_blockers"]

            final_level = "L3" if (not after_g21["g21_pass"]) else level
            reclaim_txt = (
                f"净增可用物理 +{_fmt_gib(reclaimed_phys)}"
                if reclaimed_phys > 0
                else f"可用物理变化 {_fmt_gib(reclaimed_phys)}"
            )
            summary = (
                f"[{final_level} · {trigger_source}] WinAvail {_fmt_gib(before_win)} -> {_fmt_gib(after_win)} "
                f"({reclaim_txt}) | CommitAvail {_fmt_gib(after_commit)} | "
                + ("G21 已绿灯放行" if after_g21["g21_pass"] else "仍低于 G21 红线，请处理硬大户")
            )

            ev = self.storage.save_guard_event(
                level=final_level,
                trigger_source=trigger_source,
                before_win_avail=before_win,
                after_win_avail=after_win,
                before_commit_avail=before_commit,
                after_commit_avail=after_commit,
                reclaimed_phys=reclaimed_phys,
                ready_after=after_g21["g21_pass"],
                summary=summary,
                steps=steps,
                blockers=blockers,
            )
            with self._meta_lock:
                self._last_event = ev

            # 若抢救完仍为 L3 红灯，联动外部 AI 深度归因（受 AI 自身冷却保护，不阻塞返回）
            if final_level == "L3" and self._on_l3_blocked_fn:
                try:
                    self._on_l3_blocked_fn(after_snap)
                except Exception:
                    pass

            return {
                "ok": True,
                "ready": after_g21["g21_pass"],
                "action_taken": True,
                "level": final_level,
                "reclaimed_phys_bytes": reclaimed_phys,
                "summary": summary,
                "event": ev,
                "g21": after_g21,
                "hard_blockers": blockers,
            }
        finally:
            self._run_lock.release()
