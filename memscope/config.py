"""MemScope 配置文件读写、安全脱敏与环境变量回退."""

from __future__ import annotations

import json
import os
from pathlib import Path
import threading
from typing import Any

VALID_EFFORTS: tuple[str, ...] = ("", "none", "minimal", "low", "medium", "high", "xhigh", "max")

DEFAULT_CONFIG: dict[str, Any] = {
    "api_provider": "openai_compatible",  # "openai_compatible" | "anthropic"
    "api_base_url": "http://127.0.0.1:3430/v1",
    "api_key": "",
    "api_model": "group/ember",
    "api_reasoning_effort": "medium",
    "auto_ai_enabled": False,
    "scheduled_patrol_enabled": False,
    "patrol_interval_min": 15,
    "auto_cleanup_enabled": False,
    "auto_cleanup_min_ram_pct": 78.0,
    "auto_cleanup_cooldown_sec": 300,
    # G21 主动弹性护航（训练期零干扰模式：严禁清 WSL 缓存、仅裁纯桌面白名单、协同避让外部 Keeper）
    "elastic_guard_enabled": True,
    "training_safe_mode": "auto",  # "auto" | "always" | "off"
    "allow_auto_wsl_drop_caches": False,  # 默认严禁自动清 WSL 缓存，避免打断 Kiri/容器冷启与训练 I/O
    "g21_min_win_gib": 8.0,
    "g21_min_commit_gib": 20.0,
    "g21_min_wsl_gib": 14.0,
    "guard_l1_win_gib": 9.2,
    "guard_l2_win_gib": 8.6,
    "guard_l2_commit_gib": 21.0,
    "guard_wsl_cache_gib": 3.5,
    "guard_l1_cooldown_sec": 180,
    "guard_l2_cooldown_sec": 90,
    "guard_wsl_cooldown_sec": 600,
    "wsl_probe_interval_sec": 120,
    "kiri_warmup_watch_dir": r"E:\Deeplearning\harbor\runs",
    "sample_interval_sec": 3,
    "alert_ram_pct": 82.0,
    "alert_commit_pct": 85.0,
    "alert_nonpaged_mb": 1800,
    "alert_growth_5m_mb": 600,
    "ai_cooldown_sec": 300,
    "ai_timeout_sec": 45,
    "retention_hours": 24,
}


def normalize_model_name(model: str) -> str:
    """将 Magpie UI 显示文本（如 'ember · routing group'）规范为标准模型 ID（如 'group/ember'）."""
    raw = str(model or "").strip()
    if not raw:
        return ""
    lower = raw.lower()
    for sep in ("·", "•", "|", "-", "—"):
        if sep in raw and "routing group" in lower:
            head = raw.split(sep, 1)[0].strip()
            if head:
                return head if head.startswith("group/") else f"group/{head}"
    if lower.endswith("routing group"):
        head = raw[: -len("routing group")].strip(" ·•|-—")
        if head:
            return head if head.startswith("group/") else f"group/{head}"
    return raw


def mask_secret(secret: str) -> str:
    if not secret:
        return ""
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}****{secret[-4:]}"


class ConfigStore:
    """线程安全的本地 config.json 配置管理器."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self._data: dict[str, Any] = dict(DEFAULT_CONFIG)
        self.load()

    def load(self) -> dict[str, Any]:
        with self._lock:
            merged = dict(DEFAULT_CONFIG)
            if self.path.exists():
                try:
                    raw = json.loads(self.path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        merged.update(raw)
                except Exception:
                    pass
            merged["api_model"] = normalize_model_name(str(merged.get("api_model", "")))
            if merged.get("api_reasoning_effort") not in VALID_EFFORTS:
                merged["api_reasoning_effort"] = DEFAULT_CONFIG["api_reasoning_effort"]
            self._data = merged
            return dict(self._data)

    def get_internal(self) -> dict[str, Any]:
        """返回完整配置（含解析环境变量后的有效 api_key，仅供后端内部使用）."""
        with self._lock:
            cfg = dict(self._data)
        key = str(cfg.get("api_key") or "").strip()
        if not key:
            key = (
                os.environ.get("MEMSCOPE_API_KEY", "").strip()
                or os.environ.get("OPENAI_API_KEY", "").strip()
            )
            cfg["api_key_source"] = "env" if key else "none"
        else:
            cfg["api_key_source"] = "config"
        cfg["effective_api_key"] = key
        return cfg

    def get_public(self) -> dict[str, Any]:
        """返回脱敏后的配置供前端展示."""
        cfg = self.get_internal()
        eff_key = cfg.pop("effective_api_key", "")
        cfg["api_key"] = ""
        cfg["api_key_masked"] = mask_secret(eff_key)
        cfg["has_api_key"] = bool(eff_key)
        return cfg

    def update(self, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            cur = dict(self._data)
            for k, v in patch.items():
                if k not in DEFAULT_CONFIG:
                    continue
                if k == "api_key":
                    # 空字符串表示保持原密钥；传 "__CLEAR__" 显式清空
                    if v == "__CLEAR__":
                        cur["api_key"] = ""
                    elif isinstance(v, str) and v.strip():
                        cur["api_key"] = v.strip()
                elif k in (
                    "sample_interval_sec",
                    "alert_nonpaged_mb",
                    "alert_growth_5m_mb",
                    "ai_cooldown_sec",
                    "ai_timeout_sec",
                    "retention_hours",
                    "patrol_interval_min",
                    "auto_cleanup_cooldown_sec",
                    "guard_l1_cooldown_sec",
                    "guard_l2_cooldown_sec",
                    "guard_wsl_cooldown_sec",
                    "wsl_probe_interval_sec",
                ):
                    try:
                        iv = int(v)
                        if k == "sample_interval_sec":
                            iv = max(2, min(30, iv))
                        elif k == "ai_cooldown_sec":
                            iv = max(30, min(3600, iv))
                        elif k == "ai_timeout_sec":
                            iv = max(10, min(180, iv))
                        elif k == "retention_hours":
                            iv = max(1, min(168, iv))
                        elif k == "patrol_interval_min":
                            iv = max(1, min(240, iv))
                        elif k == "auto_cleanup_cooldown_sec":
                            iv = max(60, min(7200, iv))
                        elif k in ("guard_l1_cooldown_sec", "guard_l2_cooldown_sec"):
                            iv = max(30, min(1800, iv))
                        elif k == "guard_wsl_cooldown_sec":
                            iv = max(180, min(7200, iv))
                        elif k == "wsl_probe_interval_sec":
                            iv = max(65, min(900, iv))
                        else:
                            iv = max(50, iv)
                        cur[k] = iv
                    except (TypeError, ValueError):
                        pass
                elif k in ("alert_ram_pct", "alert_commit_pct", "auto_cleanup_min_ram_pct"):
                    try:
                        fv = max(30.0, min(99.0, float(v)))
                        cur[k] = round(fv, 1)
                    except (TypeError, ValueError):
                        pass
                elif k in (
                    "g21_min_win_gib",
                    "g21_min_commit_gib",
                    "g21_min_wsl_gib",
                    "guard_l1_win_gib",
                    "guard_l2_win_gib",
                    "guard_l2_commit_gib",
                    "guard_wsl_cache_gib",
                ):
                    try:
                        fv = max(0.5, min(128.0, float(v)))
                        cur[k] = round(fv, 2)
                    except (TypeError, ValueError):
                        pass
                elif k == "training_safe_mode":
                    if v in ("auto", "always", "off"):
                        cur[k] = v
                elif k in (
                    "auto_ai_enabled",
                    "scheduled_patrol_enabled",
                    "auto_cleanup_enabled",
                    "elastic_guard_enabled",
                    "allow_auto_wsl_drop_caches",
                ):
                    cur[k] = bool(v)
                elif k == "api_provider":
                    if v in ("openai_compatible", "anthropic"):
                        cur[k] = v
                elif k == "api_reasoning_effort":
                    val = str(v or "").strip().lower()
                    if val in VALID_EFFORTS:
                        cur[k] = val
                elif k == "api_model":
                    if isinstance(v, str):
                        cur[k] = normalize_model_name(v)
                elif isinstance(v, str):
                    cur[k] = v.strip()

            self._data = cur
            self._save_locked()
        return self.get_public()

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)
