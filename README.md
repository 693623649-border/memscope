# MemScope · Windows 核心内存用途透视与外部 AI 智能清理器

<p>
  <strong>零第三方依赖</strong> · <strong>纯 Python 3.12 标准库 + Win32 原生内核 API</strong> · <strong>常驻独占内存仅 ~17 MB</strong> · <strong>内置外部大模型中文巡检与无损自动清理闭环</strong>
</p>

**MemScope** 是一款面向 Windows 10/11 的轻量级本地内存透视与智能管理工具，专门解决日常使用中「任务管理器进程加起来没多少，内存却莫名其妙飙到 80%~95%」的痛点。它直接读取 Windows 内核页表与性能计数器，按业务用途 100% 对账每一 GB 物理内存与 Commit 虚拟提交，并内嵌可自由配置的外部 LLM API（原生适配 Magpie 路由组、OpenAI 兼容、Anthropic、DeepSeek、OpenRouter、本地 Ollama），支持**中文深度诊断、白名单无损清理工具调用、以及定期自动检测与安全清理闭环**。

---

## 为什么做 MemScope？

普通任务管理器只列出扁平的进程 Working Set，容易漏掉 4 类“幽灵内存”：
1. **Commit 虚拟提交黑洞**：例如安卓模拟器/虚拟机物理独占仅 3~4 GB，却预留 11+ GB Commit，压垮整机提交上限导致频繁换页卡顿。
2. **WSL2 (`vmmemWSL`) 页缓存持有**：宿主机显示 `vmmemWSL` 占 6~8 GB，实际 Linux 内部真实程序仅数百 MB，绝大部分是未归还给 Windows 的 Linux Buffers + Cached 文件页缓存。
3. **系统级未归因占用**：内核非分页池（驱动泄漏元凶）、内核分页池、共享 DLL 页、驱动锁定页、页表与内存压缩（`Memory Compression`），造成“进程总和比系统已用少 5~8 GB”。
4. **静默慢性泄漏**：缺少进程级 5 分钟 / 15 分钟净增量斜率追踪，难以发现哪个后台进程正在悄悄爬升。

---

## 核心功能一览

### 1. 100% 物理内存账本与 Commit 水位对账
- 直调 Win32 原生 `GlobalMemoryStatusEx`、`GetPerformanceInfo`、`NtQuerySystemInformation(5 / 80)`，**无需管理员权限**即可毫秒级采集全机进程独占物理内存（Private Working Set）、Private Commit、句柄数、内核分页/非分页池、Standby 备用缓存、Modified 待写页与 Zero/Free 空闲页。
- 顶部 100% 分段账本条严丝合缝拆解：`物理已用 = 7 大用途进程独占 + 内核非分页池 + 内核分页池 + 共享页/驱动锁定/页表`，彻底消灭“消失的内存”。
- 独立 **Commit 水位条**（标出物理总量参考刻度）与 **提交膨胀黑洞榜**（`Commit - PrivateWS > 512 MB`）。

### 2. 用途分布矩形树图（Treemap）与进程透视表
- 自动将全机进程归类为 7 大业务用途：**虚拟机/WSL/模拟器**、**浏览器与 WebView**、**AI 工具与开发环境**、**Windows 系统与安全**、**办公与即时通讯**、**影音创作与游戏**、**其他桌面与应用**。
- 原生 Squarified Treemap 支持一键切换 **独占物理 WS / Commit 提交 / 5 分钟净增量**，点击任意区块或用途排行即可联动筛选下方进程分组表。
- 同名多进程自动聚合（如 `chrome.exe x15`、`svchost.exe x91`），点击行可展开查看每个 PID、父进程 PPID、线程数、句柄数、可执行路径，并提供单组/单 PID 安全瘦身与受保护白名单锁。

### 3. SQLite WAL 历史趋势与 WSL2 内部透视
- 使用本地 SQLite WAL (`memscope.db`) 持久化最近 24 小时系统趋势与进程基线，支持 `5m / 30m / 2h / 24h` 多线折线图（物理已用、Commit、WSL `vmmem`、内核非分页池）与重启不丢基线的 5m/15m 泄漏增量追踪。
- 检测到 `vmmemWSL` 运行时，后台异步限频探测 WSL 内部 `/proc/meminfo` 与 Top Linux 进程（带超时整树回收防卡死），直观拆分 **Linux 匿名进程 vs Buffers+Cached 页缓存**，并提供一键 **「无损回收 Linux 缓存」**（执行 `drop_caches`，绝不执行 `wsl --shutdown`）。

### 4. 两段式外部 AI 实时检测 + 白名单清理工具 + 定期自动清理闭环
- **第一层 · 本地零成本规则哨兵**：每 3 秒本地检测物理高水位、Commit 逼近上限、单应用巨额 Commit 差值、内核非分页池异常、5 分钟快速增长与 WSL 缓存堆积。
- **第二层 · 外部大模型中文诊断与方案生成**：
  - 支持 **Magpie 路由组**（内置 `group/ember` 预设，支持一键拉取 `/v1/models` 且自动将 `ember · routing group` 规范为 `group/ember`）、OpenAI、DeepSeek、OpenRouter、硅基流动、本地 Ollama、Anthropic。
  - 支持 **推理强度 (`effort`) 自由选择**（`默认 / none / minimal / low / medium / high / xhigh / max`），面板顶部与弹窗均可随时切换；高 `effort` 自动放宽 `max_tokens` 与超时，若思考耗尽 token 自动降档重试，保证稳定输出纯简体中文诊断与结构化清理方案。
  - **支持双轨自动运行**：
    - **异常哨兵触发**：出现 `warning`/`critical` 告警且过冷却期自动诊断。
    - **定期定时巡检**：按设定周期（`5m / 15m / 30m / 60m` 或自定义分钟）定期体检。
    - **自动安全清理开关**：巡检且超过安全水位门禁（默认物理内存 >= 75% / Commit >= 85% / WSL 缓存 >= 1.5 GB）时，自动执行方案中的无损安全工具，并实测记录 `释放前 -> 释放后` 净回收量。

#### 模型可调用的内存清理工具与安全护栏

| 工具名称 | 风险级别 | 功能说明 | 安全边界 |
| --- | --- | --- | --- |
| `drop_wsl_page_cache` | 无损安全 (`safe`) | 无损清理 WSL2 Linux 文件页缓存 (`drop_caches`) | 绝不执行 `wsl --shutdown`，不中断任何运行中 Linux 任务 |
| `trim_group_working_set` | 无损安全 (`safe`) | 对指定非受保护应用组调用 Win32 `EmptyWorkingSet` | 不关闭软件、不丢数据，自动拦截受保护系统/关键进程 |
| `trim_all_idle_working_sets` | 无损安全 (`safe`) | 对全机非受保护且大于阈值的应用批量无损瘦身 | 自动跳过白名单核心进程与自身进程 |
| `purge_standby_cache` | 无损安全 (`safe`) | 清理 Windows Standby 备用缓存列表 | 仅管理员模式下生效，非管理员自动跳过并提示 |
| `suggest_close_process` | 人工确认 (`manual_only`) | 建议用户核实后手动关闭的闲置高占用应用 | **代码层硬锁严禁自动执行**，仅在界面提供「定位进程」按钮 |

### 5. G21 自动化防卡死主动弹性护航守护（Elastic Guard）
专为自动化流水线（如 32 GiB 宿主机并行跑容器/训练/Agent 门禁 `WinAvail >= 8 GiB`、`CommitAvail >= 20 GiB`、`WSL可用 >= 14 GiB`）设计的**零 API 延迟本地分级无损自愈引擎**：
- **L1 预防级**（`WinAvail < 10.5 GiB` 或 `WSL 缓存 >= 2.0 GiB`）：提前自动执行无损 WSL2 页缓存回收 + 后台冷工作集裁剪（通过 Win32 `GetForegroundWindow` 自动保护你当前正在交互的前台窗口，且检测 `kiri-restart-*.json` 避让 Kiri 容器冷启预热期）。
- **L2 抢救级**（`WinAvail < 9.0 GiB` 或 `CommitAvail < 22.0 GiB`）：强力无损回收 + 管理员模式下清理 Standby 缓存，并落盘 `guard_events` 审计记录。
- **L3 硬大户定位级**：若无损回收后仍低于 G21 红线，立即精准点名不可压缩硬大户（如高 Commit 模拟器、大量已完成未归档的 Agent/Lody 会话、WSL 匿名高占用或页面文件上限偏低），并联动外部大模型深度诊断。
- **防 WSL 续命机制**：后台自动探测 WSL 内部间隔默认设为 `120s`（大于 `.wslconfig` 的 `vmIdleTimeout=60s`），且 `vmmemWSL` 休眠时绝不调 `wsl.exe`，彻底避免监控软件阻断 WSL 自动休眠归零。
- **自动化脚本主动抢救接口**：任何外部脚本在门禁失败前只需调用：
  ```powershell
  Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:18765/api/guard/ensure-headroom" -ContentType "application/json" -Body '{"min_win_gib":8.5,"min_commit_gib":20.5}'
  ```
  MemScope 将在 2~3 秒内无损挤出可用余量并返回 `{ready, g21, reclaimed_phys_bytes, hard_blockers}`，杜绝自动化任务被动空等。
- **Commit 天花板扩容工具**：配套 [scripts/expand_pagefile.ps1](scripts/expand_pagefile.ps1)，可一键以管理员权限安全扩容 `C:\pagefile.sys`（默认 `24~48 GiB`，把 Commit Limit 从 ~49 GiB 抬升至 ~79 GiB，支持 `-RestoreAuto` 一键还原）。

---

## 快速开始

### 环境要求
- Windows 10 / 11 (x64)
- Python 3.10+（推荐 Python 3.12，**无需 `pip install` 任何第三方依赖**）

### 启动方式
1. **桌面应用窗口模式（推荐）**：双击 [启动MemScope.bat](启动MemScope.bat) 或运行：
   ```powershell
   python -X utf8 -B run.py --app-window
   ```
   自动以 Edge/Chrome 独立窗口打开 `http://127.0.0.1:18765`。
2. **后台服务模式**：
   ```powershell
   python -X utf8 -B run.py --no-browser --port 18765
   ```
3. **终端一次性快速对账模式**：
   ```powershell
   python -X utf8 -B run.py --once
   python -X utf8 -B run.py --once --json
   ```

### 外部 API 与定期清理配置
1. 打开界面后点击右上角 **「API 配置」**（或复制 [config.example.json](config.example.json) 为 `config.json`）。
2. 选择快捷预设（如 **Magpie · `group/ember`**、DeepSeek、OpenAI、Ollama 等），填入 API Key（也可通过环境变量 `MEMSCOPE_API_KEY` 或 `OPENAI_API_KEY` 注入），点击 **「从网关拉取模型列表」** 与 **「测试连接」**。
3. 在右侧面板按需开启 **「异常触发」**、**「定期巡检」** 与 **「自动安全清理」**，即可实现无人值守的定期中文体检与无损内存维护。

> 安全提示：`config.json` 与 `memscope.db` 均已加入 `.gitignore`，API Key 仅保存在本机并在前端脱敏展示，不会随代码提交。

---

## 目录结构

```text
.
├── memscope/
│   ├── win32_mem.py      # Win32 原生 ctypes 内存/进程采集、前台保护瘦身、防续命 WSL 透视与缓存回收
│   ├── classifier.py     # 7 大业务用途归类与 100% 物理内存 / Commit 隐藏差值对账引擎
│   ├── elastic_guard.py  # G21 三级主动弹性护航守护、Kiri 预热避让、硬大户识别与 ensure-headroom 引擎
│   ├── storage.py        # SQLite WAL 历史采样、滑动窗口泄漏斜率、AI 战果与 guard_events 审计存储
│   ├── ai_detector.py    # 本地规则哨兵、外部 LLM 客户端、方案解析器、安全清理执行器与双轨调度
│   ├── config.py         # 本地 config.json 原子读写、环境变量回退、模型名规范化与密钥脱敏
│   └── server.py         # ThreadingHTTPServer 后台采样守护与 REST API 路由
├── scripts/
│   └── expand_pagefile.ps1 # 管理员一键扩容 Windows 页面文件抬高 Commit Limit（支持 -RestoreAuto 还原）
├── static/
│   ├── index.html        # 精密仪器风仪表盘骨架与配置弹窗
│   ├── styles.css        # 深石板低饱和语义样式系统（零外部 CDN，全离线可用）
│   └── app.js            # 原生 Squarified Treemap、多线趋势 Canvas、进程透视表与 AI 清理面板
├── tests/
│   └── test_memscope.py  # 真实 Win32 采集、规则解析、安全护栏与 Mock LLM 端到端测试
├── run.py                # CLI 与本地 Web 服务启动入口
├── 启动MemScope.bat       # Windows 一键独立桌面窗口启动脚本
├── config.example.json   # 脱敏示例配置模板
└── LICENSE               # MIT License
```

---

## 本地 REST API 速查

| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/snapshot?fresh=1` | 获取实时 100% 内存账本、用途分布、进程组、WSL 透视与本地哨兵告警 |
| `GET /api/history?minutes=30` | 获取 SQLite 历史趋势点（支持 1~1440 分钟） |
| `GET /api/config` / `POST /api/config` | 读取（脱敏）或更新 API、Effort、阈值、定期巡检与自动清理配置 |
| `POST /api/ai/models` | 从网关拉取 `/v1/models` 列表（`group/*` 路由组自动置顶） |
| `POST /api/ai/test` | 测试外部 API 连通性与所选 `effort` |
| `POST /api/ai/diagnose` | 触发中文诊断与方案生成（支持 `question` 追问与 `auto_execute_safe`） |
| `POST /api/ai/execute-plan` | 按白名单安全执行指定报告的全部无损方案或单条工具动作 |
| `POST /api/guard/ensure-headroom` | 自动化门禁主动抢救接口：不足水位时 2~3 秒无损挤出空间并返回最新 G21 状态 |
| `GET /api/guard/status` | 获取 G21 实时护航三线状态、24h 自愈统计与最近护航事件 |
| `POST /api/action/refresh-wsl` | 手动按需刷新 WSL 内部内存透视（平时 120s 防续命） |
| `POST /api/action/trim-all` / `trim-group` / `trim-pid` | 无损工作集瘦身（默认保护当前前台活跃窗口） |
| `POST /api/action/drop-wsl-cache` | 无损回收 WSL2 Linux 文件页缓存（不关闭 WSL） |
| `POST /api/action/purge-standby` | 清理 Windows Standby 备用缓存（需管理员权限） |

---

## 运行测试

```powershell
python -X utf8 -B -m unittest discover -s tests -v
node --check static/app.js
```

## 开源协议

本项目基于 [MIT License](LICENSE) 开源，欢迎长期维护与提交 Issue / PR。
