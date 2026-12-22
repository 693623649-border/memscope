"""SQLite WAL 历史采样、进程泄漏斜率追踪与 AI 诊断报告存储."""

from __future__ import annotations

from collections import deque
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any


class MemoryStorage:
    """线程安全的 SQLite 持久化层（带内存滑动窗口用于 O(1) 泄漏斜率计算）."""

    def __init__(self, db_path: Path, retention_hours: int = 24) -> None:
        self.db_path = db_path
        self.retention_hours = retention_hours
        self._lock = threading.Lock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=5.0)
        self._conn.row_factory = sqlite3.Row
        self._init_db()

        # 内存滑动窗口: (ts, {group_key: private_ws_bytes})，保留最近 20 分钟
        self._group_window: deque[tuple[float, dict[str, int]]] = deque()
        self._last_prune_ts = 0.0
        self._warm_window_from_db()

    def _init_db(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute("""
                CREATE TABLE IF NOT EXISTS sys_samples (
                    ts REAL PRIMARY KEY,
                    used_phys INTEGER NOT NULL,
                    total_phys INTEGER NOT NULL,
                    commit_total INTEGER NOT NULL,
                    commit_limit INTEGER NOT NULL,
                    kernel_nonpaged INTEGER NOT NULL,
                    kernel_paged INTEGER NOT NULL,
                    hidden_bytes INTEGER NOT NULL,
                    standby_bytes INTEGER NOT NULL,
                    vmmem_bytes INTEGER NOT NULL,
                    mem_pct REAL NOT NULL,
                    commit_pct REAL NOT NULL
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS group_samples (
                    ts REAL NOT NULL,
                    group_key TEXT NOT NULL,
                    priv_ws INTEGER NOT NULL,
                    commit_bytes INTEGER NOT NULL
                )
            """)
            cur.execute("""
                CREATE INDEX IF NOT EXISTS idx_group_samples_ts
                ON group_samples(ts)
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS ai_reports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    trigger_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    model TEXT NOT NULL,
                    question TEXT NOT NULL DEFAULT '',
                    summary TEXT NOT NULL,
                    analysis_md TEXT NOT NULL,
                    alerts_json TEXT NOT NULL,
                    plan_json TEXT NOT NULL DEFAULT '{}',
                    executions_json TEXT NOT NULL DEFAULT '[]',
                    latency_ms INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'ok'
                )
            """)
            # 兼容老库无损迁移
            cols = {row["name"] for row in cur.execute("PRAGMA table_info(ai_reports)").fetchall()}
            if "plan_json" not in cols:
                cur.execute("ALTER TABLE ai_reports ADD COLUMN plan_json TEXT NOT NULL DEFAULT '{}'")
            if "executions_json" not in cols:
                cur.execute("ALTER TABLE ai_reports ADD COLUMN executions_json TEXT NOT NULL DEFAULT '[]'")
            cur.execute("""
                CREATE TABLE IF NOT EXISTS guard_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    level TEXT NOT NULL,
                    trigger_source TEXT NOT NULL,
                    before_win_avail INTEGER NOT NULL,
                    after_win_avail INTEGER NOT NULL,
                    before_commit_avail INTEGER NOT NULL,
                    after_commit_avail INTEGER NOT NULL,
                    reclaimed_phys INTEGER NOT NULL,
                    ready_after INTEGER NOT NULL,
                    summary TEXT NOT NULL,
                    steps_json TEXT NOT NULL DEFAULT '[]',
                    blockers_json TEXT NOT NULL DEFAULT '[]'
                )
            """)
            self._conn.commit()

    def _warm_window_from_db(self) -> None:
        """启动时恢复最近 20 分钟的进程组基线，重启不丢失增长斜率."""
        cutoff = time.time() - 1200.0
        with self._lock:
            rows = self._conn.execute(
                "SELECT ts, group_key, priv_ws FROM group_samples WHERE ts >= ? ORDER BY ts ASC",
                (cutoff,),
            ).fetchall()
        grouped: dict[float, dict[str, int]] = {}
        for r in rows:
            ts = float(r["ts"])
            grouped.setdefault(ts, {})[str(r["group_key"])] = int(r["priv_ws"])
        for ts in sorted(grouped.keys()):
            self._group_window.append((ts, grouped[ts]))

    def compute_group_deltas(self, current_groups: dict[str, int], now: float) -> tuple[dict[str, int], dict[str, int]]:
        """返回 (5分钟净增量字典, 15分钟净增量字典)."""
        if not self._group_window:
            return {}, {}

        def _delta_since(window_sec: float) -> dict[str, int]:
            target_ts = now - window_sec
            # 找到最接近 target_ts（若运行时间不足 window_sec，则取窗口最早样本，至少跨度 >= 15s）
            baseline_ts, baseline_map = self._group_window[0]
            if now - baseline_ts < 15.0:
                return {}
            for ts, gmap in self._group_window:
                if ts <= target_ts:
                    baseline_ts, baseline_map = ts, gmap
                else:
                    break
            res: dict[str, int] = {}
            for key, cur_val in current_groups.items():
                old_val = baseline_map.get(key)
                if old_val is not None:
                    res[key] = cur_val - old_val
                else:
                    # 新启动的高内存进程也记入正增量
                    if cur_val >= 80 * 1024 * 1024:
                        res[key] = cur_val
            return res

        return _delta_since(300.0), _delta_since(900.0)

    def record_snapshot(self, analysis: dict[str, Any]) -> None:
        sys_mem = analysis["system"]
        rec = analysis["reconciliation"]
        ts = float(sys_mem["timestamp"])

        # 更新内存滑动窗口
        top_groups = analysis["app_groups"][:40]
        gmap = {g["group_key"]: int(g["private_ws_bytes"]) for g in top_groups}
        self._group_window.append((ts, gmap))
        cutoff_win = ts - 1200.0
        while self._group_window and self._group_window[0][0] < cutoff_win:
            self._group_window.popleft()

        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO sys_samples (
                    ts, used_phys, total_phys, commit_total, commit_limit,
                    kernel_nonpaged, kernel_paged, hidden_bytes, standby_bytes,
                    vmmem_bytes, mem_pct, commit_pct
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    int(rec["used_phys_bytes"]),
                    int(rec["total_phys_bytes"]),
                    int(rec["commit_total_bytes"]),
                    int(rec["commit_limit_bytes"]),
                    int(rec["kernel_nonpaged_bytes"]),
                    int(rec["kernel_paged_bytes"]),
                    int(rec["hidden_shared_driver_bytes"]),
                    int(rec["standby_bytes"]),
                    int(rec["vmmem_private_ws_bytes"]),
                    float(sys_mem["memory_load_pct"]),
                    float(sys_mem["commit_pct"]),
                ),
            )
            # group_samples 仅保留前 30 个应用，且降低落盘体积
            self._conn.executemany(
                "INSERT INTO group_samples (ts, group_key, priv_ws, commit_bytes) VALUES (?, ?, ?, ?)",
                [
                    (ts, g["group_key"], int(g["private_ws_bytes"]), int(g["commit_bytes"]))
                    for g in top_groups[:30]
                ],
            )
            if ts - self._last_prune_ts >= 300.0:
                self._last_prune_ts = ts
                prune_before = ts - max(1, self.retention_hours) * 3600.0
                self._conn.execute("DELETE FROM sys_samples WHERE ts < ?", (prune_before,))
                self._conn.execute("DELETE FROM group_samples WHERE ts < ?", (prune_before,))
            self._conn.commit()

    def get_history(self, minutes: int = 30, max_points: int = 240) -> list[dict[str, Any]]:
        minutes = max(1, min(1440, int(minutes)))
        since = time.time() - minutes * 60.0
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT ts, used_phys, total_phys, commit_total, commit_limit,
                       kernel_nonpaged, kernel_paged, hidden_bytes, standby_bytes,
                       vmmem_bytes, mem_pct, commit_pct
                FROM sys_samples
                WHERE ts >= ?
                ORDER BY ts ASC
                """,
                (since,),
            ).fetchall()
        if not rows:
            return []
        # 均匀降采样，防止大时间窗口返回过多点
        step = max(1, len(rows) // max_points)
        sampled = rows[::step]
        if sampled[-1]["ts"] != rows[-1]["ts"]:
            sampled.append(rows[-1])
        return [dict(r) for r in sampled]

    def save_ai_report(
        self,
        *,
        trigger_type: str,
        severity: str,
        model: str,
        question: str,
        summary: str,
        analysis_md: str,
        alerts: list[dict[str, Any]],
        latency_ms: int,
        status: str = "ok",
        plan: dict[str, Any] | None = None,
        executions: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        ts = time.time()
        alerts_json = json.dumps(alerts, ensure_ascii=False)
        plan_obj = plan or {"plan_title": "", "actions": []}
        exec_list = executions or []
        plan_json = json.dumps(plan_obj, ensure_ascii=False)
        executions_json = json.dumps(exec_list, ensure_ascii=False)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO ai_reports (
                    ts, trigger_type, severity, model, question,
                    summary, analysis_md, alerts_json, plan_json, executions_json, latency_ms, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    trigger_type,
                    severity,
                    model,
                    question,
                    summary,
                    analysis_md,
                    alerts_json,
                    plan_json,
                    executions_json,
                    int(latency_ms),
                    status,
                ),
            )
            report_id = int(cur.lastrowid or 0)
            # 最多保留最近 100 条 AI 报告
            self._conn.execute(
                """
                DELETE FROM ai_reports
                WHERE id NOT IN (SELECT id FROM ai_reports ORDER BY id DESC LIMIT 100)
                """
            )
            self._conn.commit()
        return {
            "id": report_id,
            "ts": ts,
            "trigger_type": trigger_type,
            "severity": severity,
            "model": model,
            "question": question,
            "summary": summary,
            "analysis_md": analysis_md,
            "alerts": alerts,
            "plan": plan_obj,
            "executions": exec_list,
            "latency_ms": int(latency_ms),
            "status": status,
        }

    def get_ai_report(self, report_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT id, ts, trigger_type, severity, model, question,
                       summary, analysis_md, alerts_json, plan_json, executions_json, latency_ms, status
                FROM ai_reports
                WHERE id = ?
                """,
                (int(report_id),),
            ).fetchone()
        return self._row_to_report(row) if row else None

    def update_ai_report_executions(self, report_id: int, executions: list[dict[str, Any]]) -> dict[str, Any] | None:
        exec_json = json.dumps(executions, ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                "UPDATE ai_reports SET executions_json = ? WHERE id = ?",
                (exec_json, int(report_id)),
            )
            self._conn.commit()
        return self.get_ai_report(report_id)

    def _row_to_report(self, r: sqlite3.Row) -> dict[str, Any]:
        try:
            alerts = json.loads(r["alerts_json"])
        except Exception:
            alerts = []
        try:
            plan = json.loads(r["plan_json"]) if r["plan_json"] else {"plan_title": "", "actions": []}
        except Exception:
            plan = {"plan_title": "", "actions": []}
        try:
            executions = json.loads(r["executions_json"]) if r["executions_json"] else []
        except Exception:
            executions = []
        return {
            "id": int(r["id"]),
            "ts": float(r["ts"]),
            "trigger_type": str(r["trigger_type"]),
            "severity": str(r["severity"]),
            "model": str(r["model"]),
            "question": str(r["question"]),
            "summary": str(r["summary"]),
            "analysis_md": str(r["analysis_md"]),
            "alerts": alerts,
            "plan": plan,
            "executions": executions,
            "latency_ms": int(r["latency_ms"]),
            "status": str(r["status"]),
        }

    def list_ai_reports(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(100, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, ts, trigger_type, severity, model, question,
                       summary, analysis_md, alerts_json, plan_json, executions_json, latency_ms, status
                FROM ai_reports
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [self._row_to_report(r) for r in rows]

    def save_guard_event(
        self,
        *,
        level: str,
        trigger_source: str,
        before_win_avail: int,
        after_win_avail: int,
        before_commit_avail: int,
        after_commit_avail: int,
        reclaimed_phys: int,
        ready_after: bool,
        summary: str,
        steps: list[dict[str, Any]],
        blockers: list[dict[str, Any]],
    ) -> dict[str, Any]:
        ts = time.time()
        steps_json = json.dumps(steps, ensure_ascii=False)
        blockers_json = json.dumps(blockers, ensure_ascii=False)
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO guard_events (
                    ts, level, trigger_source,
                    before_win_avail, after_win_avail,
                    before_commit_avail, after_commit_avail,
                    reclaimed_phys, ready_after, summary, steps_json, blockers_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    level,
                    trigger_source,
                    int(before_win_avail),
                    int(after_win_avail),
                    int(before_commit_avail),
                    int(after_commit_avail),
                    int(reclaimed_phys),
                    1 if ready_after else 0,
                    summary,
                    steps_json,
                    blockers_json,
                ),
            )
            ev_id = int(cur.lastrowid or 0)
            self._conn.execute(
                """
                DELETE FROM guard_events
                WHERE id NOT IN (SELECT id FROM guard_events ORDER BY id DESC LIMIT 200)
                """
            )
            self._conn.commit()
        return {
            "id": ev_id,
            "ts": ts,
            "level": level,
            "trigger_source": trigger_source,
            "before_win_avail": int(before_win_avail),
            "after_win_avail": int(after_win_avail),
            "before_commit_avail": int(before_commit_avail),
            "after_commit_avail": int(after_commit_avail),
            "reclaimed_phys": int(reclaimed_phys),
            "ready_after": bool(ready_after),
            "summary": summary,
            "steps": steps,
            "blockers": blockers,
        }

    def list_guard_events(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(100, int(limit)))
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, ts, level, trigger_source,
                       before_win_avail, after_win_avail,
                       before_commit_avail, after_commit_avail,
                       reclaimed_phys, ready_after, summary, steps_json, blockers_json
                FROM guard_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            try:
                steps = json.loads(r["steps_json"])
            except Exception:
                steps = []
            try:
                blockers = json.loads(r["blockers_json"])
            except Exception:
                blockers = []
            out.append({
                "id": int(r["id"]),
                "ts": float(r["ts"]),
                "level": str(r["level"]),
                "trigger_source": str(r["trigger_source"]),
                "before_win_avail": int(r["before_win_avail"]),
                "after_win_avail": int(r["after_win_avail"]),
                "before_commit_avail": int(r["before_commit_avail"]),
                "after_commit_avail": int(r["after_commit_avail"]),
                "reclaimed_phys": int(r["reclaimed_phys"]),
                "ready_after": bool(r["ready_after"]),
                "summary": str(r["summary"]),
                "steps": steps,
                "blockers": blockers,
            })
        return out

    def guard_stats_24h(self) -> dict[str, Any]:
        since = time.time() - 86400.0
        with self._lock:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt,
                       COALESCE(SUM(CASE WHEN reclaimed_phys > 0 THEN reclaimed_phys ELSE 0 END), 0) AS total_reclaimed
                FROM guard_events
                WHERE ts >= ?
                """,
                (since,),
            ).fetchone()
        return {
            "count_24h": int(row["cnt"]) if row else 0,
            "reclaimed_bytes_24h": int(row["total_reclaimed"]) if row else 0,
        }

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass
