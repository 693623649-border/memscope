"""MemScope 本地后台采样服务与 REST API 服务器（ThreadingHTTPServer，纯标准库）."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

from .ai_detector import ExternalAIDetector, evaluate_local_alerts
from .classifier import build_snapshot_analysis
from .config import ConfigStore
from .elastic_guard import ElasticMemoryGuard, detect_training_workload
from .storage import MemoryStorage
from .win32_mem import (
    DESKTOP_ONLY_TRIM_ALLOWLIST,
    Win32MemoryCollector,
    drop_wsl_page_cache,
    purge_standby_list,
    terminate_process_safe,
    trim_all_safe_working_sets,
    trim_group_working_sets,
    trim_process_working_set,
)


class MemScopeApp:
    """核心应用状态与后台采样协调器."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir
        self.static_dir = root_dir / "static"
        self.config_store = ConfigStore(root_dir / "config.json")
        cfg = self.config_store.get_internal()
        self.storage = MemoryStorage(
            root_dir / "memscope.db",
            retention_hours=int(cfg.get("retention_hours", 24)),
        )
        self.collector = Win32MemoryCollector()
        self.ai_detector = ExternalAIDetector(self.config_store, self.storage)
        self.elastic_guard = ElasticMemoryGuard(self.config_store, self.storage)

        self._state_lock = threading.Lock()
        self._latest_payload: dict[str, Any] | None = None
        self._latest_raw_procs: list[dict[str, Any]] = []
        self._stop_event = threading.Event()
        self._sampler_thread: threading.Thread | None = None

        self.ai_detector.set_runtime_hooks(
            get_processes_fn=self.get_raw_processes,
            refresh_snapshot_fn=lambda: self.sample_once(trigger_auto_ai=False, trigger_guard=False),
        )
        self.elastic_guard.set_runtime_hooks(
            get_processes_fn=self.get_raw_processes,
            refresh_snapshot_fn=lambda force_wsl=False: self.sample_once(
                trigger_auto_ai=False, trigger_guard=False, force_wsl_probe=force_wsl
            ),
            on_l3_blocked_fn=lambda snap: self.ai_detector.maybe_trigger_auto(snap, snap.get("alerts", [])),
        )

    def sample_once(
        self,
        trigger_auto_ai: bool = True,
        trigger_guard: bool = False,
        force_wsl_probe: bool = False,
    ) -> dict[str, Any]:
        cfg = self.config_store.get_internal()
        sys_mem = self.collector.collect_system_memory()
        procs = self.collector.collect_processes()
        tctx = detect_training_workload(
            str(cfg.get("kiri_warmup_watch_dir", "")),
            processes=procs,
            mode=str(cfg.get("training_safe_mode", "auto")),
        )
        has_vmmem = any(p["name_lower"] in ("vmmemwsl", "vmmem") for p in procs)
        wsl_interval = float(cfg.get("wsl_probe_interval_sec", 120))
        # 训练期拉长 WSL 探测至至少 300s（仅主动点击刷新才即时查），最大程度零打扰 WSL/Kiri
        if tctx["training_active"]:
            wsl_interval = max(wsl_interval, 300.0)
        wsl_info = self.collector.get_wsl_info(
            has_vmmem, force=force_wsl_probe, min_interval_sec=wsl_interval
        )

        # 预聚合当前每个 group 的 private_ws 用于增量计算
        cur_group_ws: dict[str, int] = {}
        for p in procs:
            if p["pid"] == 0:
                continue
            k = p["name_lower"]
            cur_group_ws[k] = cur_group_ws.get(k, 0) + p["private_ws_bytes"]

        deltas_5m, deltas_15m = self.storage.compute_group_deltas(cur_group_ws, sys_mem["timestamp"])
        analysis = build_snapshot_analysis(sys_mem, procs, wsl_info, deltas_5m, deltas_15m)
        alerts = evaluate_local_alerts(analysis, cfg, training_active=tctx["training_active"])
        self.storage.record_snapshot(analysis)

        payload = {
            **analysis,
            "alerts": alerts,
            "ai_status": self.ai_detector.status(),
            "guard_status": self.elastic_guard.status(analysis),
        }
        with self._state_lock:
            self._latest_payload = payload
            self._latest_raw_procs = procs

        # 本地零延迟弹性护航优先于外部 AI 触发，第一时间抢救 G21 余量
        if trigger_guard:
            self.elastic_guard.maybe_auto_guard(payload)
        if trigger_auto_ai:
            self.ai_detector.maybe_trigger_auto(analysis, alerts)
        return payload

    def get_latest_snapshot(self) -> dict[str, Any]:
        with self._state_lock:
            snap = self._latest_payload
        if snap is None:
            return self.sample_once(trigger_auto_ai=False, trigger_guard=False)
        out = dict(snap)
        out["ai_status"] = self.ai_detector.status()
        out["guard_status"] = self.elastic_guard.status(snap)
        return out

    def get_raw_processes(self) -> list[dict[str, Any]]:
        with self._state_lock:
            return list(self._latest_raw_procs)

    def start_background_sampler(self) -> None:
        if self._sampler_thread and self._sampler_thread.is_alive():
            return
        self._stop_event.clear()
        self.sample_once(trigger_auto_ai=False)
        self._sampler_thread = threading.Thread(
            target=self._sampler_loop,
            name="memscope-sampler",
            daemon=True,
        )
        self._sampler_thread.start()

    def _sampler_loop(self) -> None:
        while not self._stop_event.is_set():
            cfg = self.config_store.get_internal()
            interval = max(2, min(30, int(cfg.get("sample_interval_sec", 3))))
            if self._stop_event.wait(interval):
                break
            try:
                self.sample_once(trigger_auto_ai=True, trigger_guard=True)
            except Exception:
                # 单次采样异常不中断守护线程
                time.sleep(1.0)

    def shutdown(self) -> None:
        self._stop_event.set()
        if self._sampler_thread and self._sampler_thread.is_alive():
            self._sampler_thread.join(timeout=3.0)
        self.storage.close()


def _make_handler(app: MemScopeApp):
    class MemScopeHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            # 静默常规访问日志，避免刷屏
            return

        def _send_json(self, data: Any, status: int = HTTPStatus.OK) -> None:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0 or length > 2 * 1024 * 1024:
                return {}
            raw = self.rfile.read(length)
            try:
                val = json.loads(raw.decode("utf-8"))
                return val if isinstance(val, dict) else {}
            except Exception:
                return {}

        def _serve_static(self, rel_path: str) -> None:
            clean = rel_path.lstrip("/") or "index.html"
            target = (app.static_dir / clean).resolve()
            static_root = app.static_dir.resolve()
            if static_root not in target.parents and target != static_root:
                self.send_error(HTTPStatus.FORBIDDEN)
                return
            if not target.is_file():
                self.send_error(HTTPStatus.NOT_FOUND)
                return
            mime, _ = mimetypes.guess_type(str(target))
            if not mime:
                mime = "application/octet-stream"
            if mime.startswith("text/") or mime in ("application/javascript", "application/json"):
                mime = f"{mime}; charset=utf-8"
            body = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/api/snapshot":
                if qs.get("fresh", ["0"])[0] == "1":
                    self._send_json(app.sample_once(trigger_auto_ai=False))
                else:
                    self._send_json(app.get_latest_snapshot())
                return

            if path == "/api/history":
                mins = int(qs.get("minutes", ["30"])[0])
                self._send_json({"minutes": mins, "points": app.storage.get_history(minutes=mins)})
                return

            if path == "/api/config":
                self._send_json(app.config_store.get_public())
                return

            if path == "/api/ai/reports":
                limit = int(qs.get("limit", ["20"])[0])
                self._send_json({
                    "status": app.ai_detector.status(),
                    "reports": app.storage.list_ai_reports(limit=limit),
                })
                return

            if path == "/api/guard/status":
                snap = app.get_latest_snapshot()
                limit = int(qs.get("limit", ["15"])[0])
                self._send_json({
                    "status": app.elastic_guard.status(snap),
                    "events": app.storage.list_guard_events(limit=limit),
                })
                return

            if path == "/api/health":
                self._send_json({"ok": True, "ts": time.time()})
                return

            self._serve_static(path)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            body = self._read_json_body()

            if path == "/api/config":
                updated = app.config_store.update(body)
                self._send_json({"ok": True, "config": updated})
                return

            if path == "/api/ai/test":
                res = app.ai_detector.test_connection(override_cfg=body or None)
                self._send_json(res)
                return

            if path == "/api/ai/models":
                res = app.ai_detector.list_models(override_cfg=body or None)
                self._send_json(res)
                return

            if path == "/api/guard/ensure-headroom":
                min_win = body.get("min_win_gib")
                min_commit = body.get("min_commit_gib")
                min_wsl = body.get("min_wsl_gib")
                force_reclaim = bool(body.get("force", False))
                source = str(body.get("source", "api_ensure_headroom")).strip() or "api_ensure_headroom"
                res = app.elastic_guard.ensure_headroom(
                    min_win_gib=float(min_win) if min_win is not None else None,
                    min_commit_gib=float(min_commit) if min_commit is not None else None,
                    min_wsl_gib=float(min_wsl) if min_wsl is not None else None,
                    force_reclaim=force_reclaim,
                    trigger_source=source,
                )
                self._send_json(res)
                return

            if path == "/api/action/refresh-wsl":
                snap = app.sample_once(trigger_auto_ai=False, trigger_guard=False, force_wsl_probe=True)
                self._send_json({"ok": True, "wsl": snap["wsl"]})
                return

            if path == "/api/ai/diagnose":
                snap = app.sample_once(trigger_auto_ai=False, trigger_guard=False, force_wsl_probe=True)
                question = str(body.get("question", "")).strip()
                auto_exec = bool(body.get("auto_execute_safe", False))
                res = app.ai_detector.trigger_manual(
                    snap, snap["alerts"], question=question, auto_execute_safe=auto_exec
                )
                self._send_json(res)
                return

            if path == "/api/ai/execute-plan":
                report_id = int(body.get("report_id", 0))
                action_index = body.get("action_index")
                idx = int(action_index) if action_index is not None else None
                res = app.ai_detector.execute_report_plan(report_id, action_index=idx, mode="manual")
                self._send_json(res)
                return

            if path == "/api/action/drop-wsl-cache":
                tctx = app.elastic_guard.get_training_context()
                force_drop = bool(body.get("force", False))
                if tctx["training_active"] and not force_drop:
                    self._send_json({
                        "ok": False,
                        "blocked_by_training": True,
                        "message": f"当前处于训练保护模式（{'; '.join(tctx['reasons'][:2])}），已阻止清理 WSL 页缓存以防 Kiri/容器超时。",
                    })
                    return
                res = drop_wsl_page_cache(timeout=6.0)
                if res.get("ok"):
                    time.sleep(0.3)
                    app.sample_once(trigger_auto_ai=False, trigger_guard=False, force_wsl_probe=True)
                self._send_json(res)
                return

            if path == "/api/action/trim-pid":
                pid = int(body.get("pid", 0))
                res = trim_process_working_set(pid)
                if res.get("ok"):
                    app.sample_once(trigger_auto_ai=False)
                self._send_json(res)
                return

            if path == "/api/action/trim-group":
                group_key = str(body.get("group_key", "")).lower().strip()
                res = trim_group_working_sets(app.get_raw_processes(), group_key)
                app.sample_once(trigger_auto_ai=False)
                self._send_json(res)
                return

            if path == "/api/action/trim-all":
                min_mb = float(body.get("min_mb", 30.0))
                tctx = app.elastic_guard.get_training_context()
                res = trim_all_safe_working_sets(
                    app.get_raw_processes(),
                    min_mb=min_mb,
                    protect_foreground=True,
                    allowlist_only=DESKTOP_ONLY_TRIM_ALLOWLIST if tctx["training_active"] else None,
                )
                app.sample_once(trigger_auto_ai=False, trigger_guard=False)
                self._send_json(res)
                return

            if path == "/api/action/purge-standby":
                res = purge_standby_list()
                if res.get("ok"):
                    app.sample_once(trigger_auto_ai=False)
                self._send_json(res)
                return

            if path == "/api/action/terminate-pid":
                pid = int(body.get("pid", 0))
                name_hint = str(body.get("name", ""))
                res = terminate_process_safe(pid, name_hint=name_hint)
                if res.get("ok"):
                    time.sleep(0.15)
                    app.sample_once(trigger_auto_ai=False)
                self._send_json(res)
                return

            self._send_json({"ok": False, "error": f"Unknown endpoint: {path}"}, status=HTTPStatus.NOT_FOUND)

    return MemScopeHandler


class MemScopeHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    # Windows 上严禁 allow_reuse_address=True，避免双进程同端口撞车双倍触发清理
    allow_reuse_address = False


def create_server(app: MemScopeApp, host: str = "127.0.0.1", port: int = 18765) -> MemScopeHTTPServer:
    return MemScopeHTTPServer((host, port), _make_handler(app))
