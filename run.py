"""MemScope 启动入口（支持桌面独立窗口模式、普通浏览器模式与单次 CLI 诊断）."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import threading
import webbrowser

from memscope.ai_detector import fmt_gb
from memscope.server import MemScopeApp, create_server
from memscope.win32_mem import acquire_single_instance_mutex, release_single_instance_mutex


def _open_ui(url: str, app_window: bool) -> None:
    if app_window:
        # 优先使用 Edge/Chrome 独立应用窗口模式，提供类原生桌面应用体验
        candidates = [
            Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
            Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        ]
        for exe in candidates:
            if exe.exists():
                try:
                    subprocess.Popen(
                        [str(exe), f"--app={url}", "--window-size=1420,920"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    return
                except Exception:
                    pass
        which_edge = shutil.which("msedge") or shutil.which("chrome")
        if which_edge:
            try:
                subprocess.Popen(
                    [which_edge, f"--app={url}", "--window-size=1420,920"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return
            except Exception:
                pass
    webbrowser.open(url)


def _print_cli_summary(snap: dict) -> None:
    s = snap["system"]
    r = snap["reconciliation"]
    print("=== MemScope 核心内存快照 ===")
    print(f"物理内存: {fmt_gb(r['used_phys_bytes'])} / {fmt_gb(r['total_phys_bytes'])} ({s['memory_load_pct']:.1f}%) | 可用 {fmt_gb(r['avail_phys_bytes'])}")
    print(f"物理拆解: 进程独占WS {fmt_gb(r['process_private_ws_sum_bytes'])} | 内核非分页池 {fmt_gb(r['kernel_nonpaged_bytes'])} | 内核分页池 {fmt_gb(r['kernel_paged_bytes'])} | 共享/驱动/隐藏 {fmt_gb(r['hidden_shared_driver_bytes'])}")
    print(f"虚拟提交: {fmt_gb(r['commit_total_bytes'])} / {fmt_gb(r['commit_limit_bytes'])} ({s['commit_pct']:.1f}%)")
    print("\n--- 用途分布 ---")
    for c in snap["categories"]:
        if c["private_ws_bytes"] > 0:
            print(f"  {c['label']:18s} 独占WS={fmt_gb(c['private_ws_bytes']):>9s} | Commit={fmt_gb(c['commit_bytes']):>9s} | {c['process_count']} 进程")
    print("\n--- Top 10 应用 ---")
    for g in snap["app_groups"][:10]:
        print(f"  {g['name']:24s} x{g['count']:<3d} 独占WS={fmt_gb(g['private_ws_bytes']):>9s} | Commit={fmt_gb(g['commit_bytes']):>9s} [{g['category_label']}]")
    if snap["alerts"]:
        print("\n--- 本地哨兵告警 ---")
        for a in snap["alerts"]:
            print(f"  [{a['severity'].upper()}] {a['title']} — {a['detail']}")


def main() -> int:
    parser = argparse.ArgumentParser(description="MemScope: Windows 核心内存用途透视与外部 AI 巡检器")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1）")
    parser.add_argument("--port", type=int, default=18765, help="监听端口（默认 18765）")
    parser.add_argument("--no-browser", action="store_true", help="启动服务但不自动打开界面")
    parser.add_argument("--app-window", action="store_true", help="以 Edge/Chrome 独立桌面应用窗口打开")
    parser.add_argument("--once", action="store_true", help="仅在终端输出一次快照报告并退出")
    parser.add_argument("--json", action="store_true", help="配合 --once 输出原始 JSON")
    args = parser.parse_args()

    root_dir = Path(__file__).resolve().parent
    app = MemScopeApp(root_dir)

    if args.once:
        snap = app.sample_once(trigger_auto_ai=False)
        if args.json:
            print(json.dumps(snap, ensure_ascii=False, indent=2))
        else:
            _print_cli_summary(snap)
        app.shutdown()
        return 0

    # 单实例 Win32 互斥锁：防止重复启动两个 MemScope 实例对同一数据库和系统双倍触发清理
    mutex_name = f"Local\\MemScope_SingleInstance_{args.port}"
    got_mutex, mutex_handle = acquire_single_instance_mutex(mutex_name)
    if not got_mutex:
        url = f"http://{args.host}:{args.port}"
        print(f"MemScope 已在运行 ({url})，无需重复启动。", flush=True)
        if not args.no_browser:
            _open_ui(url, args.app_window)
        app.shutdown()
        return 0

    app.start_background_sampler()
    try:
        server = create_server(app, host=args.host, port=args.port)
    except OSError as exc:
        print(f"端口 {args.port} 已被占用，启动取消: {exc}", flush=True)
        release_single_instance_mutex(mutex_handle)
        app.shutdown()
        return 1

    actual_port = server.server_address[1]
    url = f"http://{args.host}:{actual_port}"
    print(f"MemScope 已启动: {url} (PID={os.getpid()})，按 Ctrl+C 退出。", flush=True)

    def _handle_sig(_signum: int, _frame: object) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _handle_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_sig)

    if not args.no_browser:
        threading.Timer(0.4, _open_ui, args=(url, args.app_window)).start()

    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()
        app.shutdown()
        release_single_instance_mutex(mutex_handle)
        print("MemScope 已安全退出。", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
