@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo 正在启动 MemScope 核心内存透视与 AI 巡检器...
python -X utf8 -B run.py --app-window
pause
