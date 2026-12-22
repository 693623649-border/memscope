"""MemScope 全链路自动化测试（真实 Win32 采集 + Mock 外部 LLM API + HTTP 端点 + 边界负测）."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.request

from memscope.ai_detector import evaluate_local_alerts, parse_model_response
from memscope.classifier import classify_process
from memscope.config import normalize_model_name
from memscope.elastic_guard import (
    detect_training_workload,
    evaluate_g21_status,
    identify_hard_blockers,
    is_kiri_warmup_active,
)
from memscope.server import MemScopeApp, create_server
from memscope.win32_mem import (
    PROTECTED_PROCESS_NAMES,
    acquire_single_instance_mutex,
    release_single_instance_mutex,
    terminate_process_safe,
    trim_group_working_sets,
    trim_process_working_set,
)


class _MockLLMHandler(BaseHTTPRequestHandler):
    call_count = 0
    last_path = ""
    last_payload: dict = {}

    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path.endswith("/models"):
            resp = {
                "data": [
                    {"id": "opencode-go/muse-ember-1.1"},
                    {"id": "group/ember"},
                    {"id": "group/general"},
                ]
            }
            raw = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self.send_error(404)

    def do_POST(self):
        type(self).call_count += 1
        type(self).last_path = self.path
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        type(self).last_payload = body

        if self.path.endswith("/messages"):
            resp = {"content": [{"type": "text", "text": "### 1. 一句话判定\n需关注：测试 Anthropic 诊断成功。"}]}
        else:
            resp = {
                "choices": [
                    {
                        "message": {
                            "content": (
                                "### 1. 一句话判定\n"
                                "【需关注】物理内存主要由模拟器与 WSL2 占用。\n"
                                "### 2. 核心占用与隐性内存拆解\n"
                                "- `MuMuNxDevice.exe` 存在较大 Commit 预留。\n"
                                "- `vmmemWSL` 持有可回收缓存。\n"
                                "### 3. 智能清理方案说明\n"
                                "- 先批量无损瘦身普通闲置进程。\n"
                                "```json\n"
                                "{\n"
                                "  \"severity\": \"warning\",\n"
                                "  \"summary_zh\": \"模拟器与WSL缓存偏高，建议执行无损瘦身\",\n"
                                "  \"plan_title\": \"批量工作集瘦身 + 模拟器人工核查\",\n"
                                "  \"actions\": [\n"
                                "    {\"tool\": \"trim_all_idle_working_sets\", \"args\": {\"min_mb\": 80}, \"risk\": \"safe\", \"expected_reclaim_mb\": 300, \"reason\": \"无损释放闲置应用工作集\"},\n"
                                "    {\"tool\": \"trim_group_working_set\", \"args\": {\"group_key\": \"svchost.exe\"}, \"risk\": \"safe\", \"expected_reclaim_mb\": 100, \"reason\": \"受保护进程应被自动过滤\"},\n"
                                "    {\"tool\": \"suggest_close_process\", \"args\": {\"group_key\": \"mumunxdevice.exe\"}, \"risk\": \"safe\", \"expected_reclaim_mb\": 3500, \"reason\": \"高风险项应强制锁为manual_only\"}\n"
                                "  ]\n"
                                "}\n"
                                "```"
                            )
                        }
                    }
                ]
            }
        raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class MemScopeTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        # 复用真实 static 目录以便验证静态资源路由
        project_static = Path(__file__).resolve().parent.parent / "static"
        self.app = MemScopeApp(self.tmp_root)
        self.app.static_dir = project_static

    def tearDown(self) -> None:
        self.app.shutdown()
        self._tmp.cleanup()

    def test_g21_evaluation_and_kiri_warmup_guard(self) -> None:
        GIB = 1024 ** 3
        fake_snap = {
            "reconciliation": {
                "avail_phys_bytes": int(7.2 * GIB),
                "commit_total_bytes": int(34.0 * GIB),
                "commit_limit_bytes": int(49.0 * GIB),
            },
            "wsl": {
                "running": True,
                "available": True,
                "mem_available_bytes": int(16.0 * GIB),
                "buffers_bytes": int(2.5 * GIB),
                "cached_bytes": int(1.0 * GIB),
                "anon_pages_bytes": int(0.5 * GIB),
            },
            "app_groups": [
                {
                    "group_key": "mumunxdevice.exe",
                    "name": "MuMuNxDevice.exe",
                    "category": "vm_wsl",
                    "count": 1,
                    "private_ws_bytes": int(1.0 * GIB),
                    "commit_bytes": int(11.5 * GIB),
                    "commit_gap_bytes": int(10.5 * GIB),
                },
                {
                    "group_key": "lody.exe",
                    "name": "lody.exe",
                    "category": "ai_dev",
                    "count": 24,
                    "private_ws_bytes": int(2.6 * GIB),
                    "commit_bytes": int(3.8 * GIB),
                    "commit_gap_bytes": int(1.2 * GIB),
                },
            ],
        }
        g21 = evaluate_g21_status(fake_snap, self.app.config_store.get_internal())
        self.assertFalse(g21["g21_pass"])
        self.assertEqual(g21["state"], "blocked")
        self.assertFalse(g21["win_ok"])
        self.assertFalse(g21["commit_ok"])
        kinds = {b["kind"] for b in identify_hard_blockers(fake_snap)}
        self.assertIn("commit_hog", kinds)
        self.assertIn("idle_sessions", kinds)
        self.assertIn("low_pagefile_limit", kinds)

        # 验证 Kiri 预热期标记检测
        warmup_dir = self.tmp_root / "fake_harbor_runs" / "rl-v84"
        warmup_dir.mkdir(parents=True, exist_ok=True)
        marker = warmup_dir / "kiri-restart-20261222.json"
        marker.write_text('{"status":"warming"}', encoding="utf-8")
        active, found = is_kiri_warmup_active(str(self.tmp_root / "fake_harbor_runs"), max_age_sec=600.0)
        self.assertTrue(active)
        self.assertIn("kiri-restart-20261222.json", found)

        # 验证高 WinAvail (14 GiB) + 高 WSL 缓存 (4 GiB) 时绝不误触发 L1/L2 清理
        healthy_wsl_snap = {
            "reconciliation": {
                "avail_phys_bytes": int(14.0 * GIB),
                "commit_total_bytes": int(24.0 * GIB),
                "commit_limit_bytes": int(49.0 * GIB),
            },
            "wsl": {
                "running": True,
                "available": True,
                "mem_available_bytes": int(16.0 * GIB),
                "buffers_bytes": int(3.0 * GIB),
                "cached_bytes": int(1.0 * GIB),
                "anon_pages_bytes": int(0.5 * GIB),
            },
            "app_groups": [],
        }
        g21_ok = evaluate_g21_status(healthy_wsl_snap, self.app.config_store.get_internal())
        self.assertTrue(g21_ok["g21_pass"])
        self.assertEqual(g21_ok["suggested_level"], "NONE")

    def test_training_safe_mode_blocks_wsl_drop_and_protects_runtime(self) -> None:
        # 1. 验证 python/pythonw/ssh/docker 均在永久受保护清单
        for proc_name in ("python.exe", "pythonw.exe", "ssh.exe", "docker.exe", "vmmemwsl"):
            self.assertIn(proc_name, PROTECTED_PROCESS_NAMES)
        res_py = trim_group_working_sets([], "pythonw.exe")
        self.assertFalse(res_py["ok"])

        # 2. 模拟活跃训练目录（live_status.json phase=running + mem-keeper 心跳）
        runs_root = self.tmp_root / "harbor_runs"
        stage_dir = runs_root / "sft2" / "rl-v84s3-stage3"
        keeper_dir = runs_root / "sft2" / "rl-v84s3-audit" / "mem-keeper"
        stage_dir.mkdir(parents=True, exist_ok=True)
        keeper_dir.mkdir(parents=True, exist_ok=True)
        (stage_dir / "live_status.json").write_text(
            json.dumps({"phase": "running", "policy_step": 128}), encoding="utf-8"
        )
        (keeper_dir / "latest.json").write_text(json.dumps({"at": "now"}), encoding="utf-8")

        tctx = detect_training_workload(str(runs_root), processes=[], mode="auto")
        self.assertTrue(tctx["training_active"])
        self.assertTrue(tctx["external_keeper_active"])

        # 3. 即使强制开启 allow_auto_wsl_drop_caches 且强制抢救，训练期必须 100% 拦截 drop_wsl_page_cache
        self.app.config_store.update({
            "kiri_warmup_watch_dir": str(runs_root),
            "training_safe_mode": "auto",
            "allow_auto_wsl_drop_caches": True,
        })
        with mock.patch("memscope.elastic_guard.drop_wsl_page_cache") as mock_drop:
            res = self.app.elastic_guard.ensure_headroom(
                min_win_gib=99.0, force_reclaim=True, trigger_source="test_training_lock"
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["training_active"])
            mock_drop.assert_not_called()

        # 4. 单实例 Win32 互斥锁测试
        mname = f"Local\\MemScope_UnitTest_{int(time.time() * 1000)}"
        ok1, h1 = acquire_single_instance_mutex(mname)
        self.assertTrue(ok1)
        ok2, h2 = acquire_single_instance_mutex(mname)
        self.assertFalse(ok2)
        self.assertIsNone(h2)
        release_single_instance_mutex(h1)
        ok3, h3 = acquire_single_instance_mutex(mname)
        self.assertTrue(ok3)
        release_single_instance_mutex(h3)

    def test_plan_parser_safety_guards(self) -> None:
        raw = (
            "<think>internal english thought</think>\n"
            "### 1. 一句话判定\n【需关注】测试中文正文。\n"
            "```json\n"
            '{"severity":"warning","summary_zh":"中文摘要","plan_title":"测试方案","actions":['
            '{"tool":"trim_group_working_set","args":{"group_key":"vmmemwsl"},"risk":"safe","reason":"应过滤受保护"},'
            '{"tool":"suggest_close_process","args":{"group_key":"chrome.exe"},"risk":"safe","reason":"应强锁manual_only"},'
            '{"tool":"drop_wsl_page_cache","args":{},"risk":"safe","expected_reclaim_mb":1500,"reason":"无损清理"}'
            "]}\n```"
        )
        clean_md, sev, summary, plan = parse_model_response(raw, [], is_admin=False)
        self.assertNotIn("<think>", clean_md)
        self.assertNotIn("```json", clean_md)
        self.assertEqual(sev, "warning")
        self.assertEqual(summary, "中文摘要")
        tools = [(a["tool"], a["risk"]) for a in plan["actions"]]
        self.assertNotIn(("trim_group_working_set", "safe"), tools)
        self.assertIn(("suggest_close_process", "manual_only"), tools)
        self.assertIn(("drop_wsl_page_cache", "safe"), tools)

    def test_magpie_model_normalization(self) -> None:
        self.assertEqual(normalize_model_name("ember · routing group"), "group/ember")
        self.assertEqual(normalize_model_name("group/ember"), "group/ember")
        self.assertEqual(normalize_model_name("general • routing group"), "group/general")
        self.assertEqual(normalize_model_name("deepseek-chat"), "deepseek-chat")

    def test_classifier_categories(self) -> None:
        self.assertEqual(classify_process("vmmemWSL"), "vm_wsl")
        self.assertEqual(classify_process("MuMuNxDevice.exe"), "vm_wsl")
        self.assertEqual(classify_process("chrome.exe"), "browser")
        self.assertEqual(classify_process("msedgewebview2.exe"), "browser")
        self.assertEqual(classify_process("lody.exe"), "ai_dev")
        self.assertEqual(classify_process("python.exe"), "ai_dev")
        self.assertEqual(classify_process("MsMpEng.exe"), "system")
        self.assertEqual(classify_process("WeChat.exe"), "comm_office")

    def test_real_win32_snapshot_and_reconciliation(self) -> None:
        snap = self.app.sample_once(trigger_auto_ai=False)
        rec = snap["reconciliation"]
        self.assertGreater(rec["total_phys_bytes"], 1024 ** 3)
        self.assertGreater(snap["system"]["process_count"], 20)
        self.assertGreater(len(snap["app_groups"]), 10)
        # 100% 物理内存账本校验：分段之和应与物理总内存高度吻合（允许极端瞬时差 < 5%）
        seg_sum = sum(s["bytes"] for s in snap["phys_segments"])
        diff_ratio = abs(seg_sum - rec["total_phys_bytes"]) / rec["total_phys_bytes"]
        self.assertLess(diff_ratio, 0.05, f"Physical ledger drift too high: {diff_ratio:.3f}")

        # 确认写入 SQLite 历史表
        hist = self.app.storage.get_history(minutes=10)
        self.assertGreaterEqual(len(hist), 1)

    def test_protected_process_safety_guards(self) -> None:
        res_sys = terminate_process_safe(4, "System")
        self.assertFalse(res_sys["ok"])
        res_wsl = terminate_process_safe(999999, "vmmemWSL")
        self.assertFalse(res_wsl["ok"])
        res_trim = trim_process_working_set(0)
        self.assertFalse(res_trim["ok"])

    def test_http_server_and_mock_llm_pipeline(self) -> None:
        # 启动本地 Mock LLM 服务
        _MockLLMHandler.call_count = 0
        mock_llm = HTTPServer(("127.0.0.1", 0), _MockLLMHandler)
        llm_port = mock_llm.server_address[1]
        llm_thread = threading.Thread(target=mock_llm.serve_forever, daemon=True)
        llm_thread.start()

        # 启动 MemScope HTTP 服务（随机空闲端口）
        server = create_server(self.app, host="127.0.0.1", port=0)
        port = server.server_address[1]
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()

        try:
            base = f"http://127.0.0.1:{port}"
            # 1. 静态页可访问
            with urllib.request.urlopen(f"{base}/", timeout=5) as r:
                html = r.read().decode("utf-8")
                self.assertEqual(r.status, 200)
                self.assertIn("MemScope", html)

            # 2. 快照接口正常
            with urllib.request.urlopen(f"{base}/api/snapshot?fresh=1", timeout=5) as r:
                snap = json.loads(r.read().decode("utf-8"))
                self.assertIn("reconciliation", snap)
                self.assertIn("app_groups", snap)

            # 3. 更新配置指向 Mock Magpie OpenAI 兼容 API（含路由组显示名自动规范 + effort 透传 + 脱敏校验）
            cfg_req = urllib.request.Request(
                f"{base}/api/config",
                data=json.dumps({
                    "api_provider": "openai_compatible",
                    "api_base_url": f"http://127.0.0.1:{llm_port}/v1",
                    "api_key": "sk-test-secret-998877",
                    "api_model": "ember · routing group",
                    "api_reasoning_effort": "high",
                    "auto_ai_enabled": True,
                    "auto_cleanup_enabled": True,
                    "alert_ram_pct": 30.0,  # 故意设低阈值验证自动触发与冷却
                    "ai_cooldown_sec": 300,
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(cfg_req, timeout=5) as r:
                cfg_res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(cfg_res["ok"])
                self.assertEqual(cfg_res["config"]["api_model"], "group/ember")
                self.assertEqual(cfg_res["config"]["api_reasoning_effort"], "high")
                self.assertTrue(cfg_res["config"]["has_api_key"])
                self.assertEqual(cfg_res["config"]["api_key"], "")
                self.assertIn("****", cfg_res["config"]["api_key_masked"])

            # 3.5 拉取模型列表接口（group/* 应置顶）
            models_req = urllib.request.Request(
                f"{base}/api/ai/models",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(models_req, timeout=5) as r:
                m_res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(m_res["ok"])
                self.assertEqual(m_res["models"][0], "group/ember")
                self.assertIn("group/ember", m_res["groups"])

            # 4. 测试连接接口（核验 model 自动规范为 group/ember 且 reasoning_effort 透传）
            test_req = urllib.request.Request(
                f"{base}/api/ai/test",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(test_req, timeout=5) as r:
                test_res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(test_res["ok"])
                self.assertEqual(test_res["model"], "group/ember")
                self.assertEqual(test_res["reasoning_effort"], "high")
                self.assertEqual(_MockLLMHandler.last_payload.get("model"), "group/ember")
                self.assertEqual(_MockLLMHandler.last_payload.get("reasoning_effort"), "high")

            # 5. 手动触发外部 AI 诊断（校验中文剥离JSON、方案解析、受保护过滤、manual_only强锁及免批自动执行）
            diag_req = urllib.request.Request(
                f"{base}/api/ai/diagnose",
                data=json.dumps({"question": "哪些进程占了最多Commit？"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(diag_req, timeout=10) as r:
                diag_res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(diag_res["ok"])
                rep = diag_res["report"]
                self.assertIn("MuMuNxDevice", rep["analysis_md"])
                self.assertNotIn("```json", rep["analysis_md"])
                self.assertEqual(rep["summary"], "模拟器与WSL缓存偏高，建议执行无损瘦身")
                actions = rep["plan"]["actions"]
                self.assertEqual(len(actions), 2)  # svchost.exe 已被受保护白名单过滤
                self.assertEqual(actions[0]["tool"], "trim_all_idle_working_sets")
                self.assertEqual(actions[0]["risk"], "safe")
                self.assertEqual(actions[1]["tool"], "suggest_close_process")
                self.assertEqual(actions[1]["risk"], "manual_only")
                # 默认 auto_cleanup_enabled=True，模型产出方案后无需批准即自动执行无损 safe 动作
                self.assertIsNotNone(diag_res.get("auto_execution"))
                self.assertTrue(diag_res["auto_execution"]["ok"])
                self.assertEqual(len(diag_res["auto_execution"]["execution"]["steps"]), 1)
                self.assertEqual(len(rep["executions"]), 1)

            # 5.5 也可手动再次触发执行该报告的无损安全清理方案（验证累计落盘 executions）
            exec_req = urllib.request.Request(
                f"{base}/api/ai/execute-plan",
                data=json.dumps({"report_id": rep["id"]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(exec_req, timeout=10) as r:
                exec_res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(exec_res["ok"])
                self.assertEqual(len(exec_res["execution"]["steps"]), 1)  # 仅执行了 safe 工具，绝不执行 manual_only
                self.assertGreaterEqual(len(exec_res["report"]["executions"]), 2)

            # 6. 验证自动哨兵触发一次后冷却期生效（不会连续刷爆 API）
            count_before = _MockLLMHandler.call_count
            snap_low = self.app.sample_once(trigger_auto_ai=True)
            self.assertGreater(len(evaluate_local_alerts(snap_low, self.app.config_store.get_internal())), 0)
            time.sleep(0.35)
            count_after_first = _MockLLMHandler.call_count
            self.assertEqual(count_after_first, count_before + 1)
            # 冷却期内再次采样不应重复触发
            self.app.sample_once(trigger_auto_ai=True)
            time.sleep(0.25)
            self.assertEqual(_MockLLMHandler.call_count, count_after_first)

            # 7. 验证报告列表接口落盘可读
            with urllib.request.urlopen(f"{base}/api/ai/reports", timeout=5) as r:
                rep_res = json.loads(r.read().decode("utf-8"))
                self.assertGreaterEqual(len(rep_res["reports"]), 2)

            # 8. 验证 G21 主动弹性护航状态与 ensure-headroom 抢救接口
            with urllib.request.urlopen(f"{base}/api/guard/status", timeout=5) as r:
                gs = json.loads(r.read().decode("utf-8"))
                self.assertIn("g21", gs["status"])

            # 8.1 极低目标阈值应毫秒级直通且不触发动作
            ok_req = urllib.request.Request(
                f"{base}/api/guard/ensure-headroom",
                data=json.dumps({"min_win_gib": 0.1, "min_commit_gib": 0.1, "min_wsl_gib": 0.1}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(ok_req, timeout=10) as r:
                ok_res = json.loads(r.read().decode("utf-8"))
                self.assertTrue(ok_res["ok"])
                self.assertTrue(ok_res["ready"])
                self.assertFalse(ok_res["action_taken"])

            # 8.2 显式 force=True 验证完整抢救路径与 guard_events 落盘（mock drop_wsl_page_cache 绝不打扰宿主机 Kiri）
            with mock.patch("memscope.elastic_guard.drop_wsl_page_cache") as mock_drop:
                force_req = urllib.request.Request(
                    f"{base}/api/guard/ensure-headroom",
                    data=json.dumps({"min_win_gib": 0.1, "min_commit_gib": 0.1, "force": True, "source": "unit_test"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(force_req, timeout=15) as r:
                    f_res = json.loads(r.read().decode("utf-8"))
                    self.assertTrue(f_res["ok"])
                    self.assertTrue(f_res["action_taken"])
                    self.assertIn("event", f_res)
                    self.assertGreaterEqual(len(self.app.storage.list_guard_events(limit=5)), 1)
                mock_drop.assert_not_called()
        finally:
            server.shutdown()
            server.server_close()
            mock_llm.shutdown()
            mock_llm.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
