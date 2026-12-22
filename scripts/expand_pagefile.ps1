<#
.SYNOPSIS
  安全扩容 Windows 虚拟内存页面文件（Pagefile），抬高整机 Commit Limit（如 49 GiB -> 79 GiB），
  彻底消除“物理内存宽裕却因 Commit 余量 < 20 GiB 导致自动化门禁 G21 假性卡死”的问题。
.EXAMPLE
  # 默认将 C:\pagefile.sys 设为 初始 24 GiB / 最大 48 GiB（需管理员权限，重启生效）
  powershell -ExecutionPolicy Bypass -File scripts\expand_pagefile.ps1
.EXAMPLE
  # 一键还原 Windows 自动管理页面文件
  powershell -ExecutionPolicy Bypass -File scripts\expand_pagefile.ps1 -RestoreAuto
#>

param(
    [string]$PageFilePath = "C:\pagefile.sys",
    [int]$InitialSizeMB = 24576,
    [int]$MaximumSizeMB = 49152,
    [switch]$RestoreAuto
)

$ErrorActionPreference = "Stop"

# 检查管理员权限
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Warning "修改 Windows 页面文件设置需要管理员权限。"
    Write-Host "请右键点击 PowerShell 选择「以管理员身份运行」，再执行："
    if ($RestoreAuto) {
        Write-Host "  powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -RestoreAuto"
    } else {
        Write-Host "  powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -PageFilePath `"$PageFilePath`" -InitialSizeMB $InitialSizeMB -MaximumSizeMB $MaximumSizeMB"
    }
    exit 1
}

$cs = Get-CimInstance Win32_ComputerSystem
if ($RestoreAuto) {
    Set-CimInstance -InputObject $cs -Property @{ AutomaticManagedPagefile = $true }
    Write-Host "已还原为 Windows 自动管理页面文件（AutomaticManagedPagefile = True）。重启电脑后生效。" -ForegroundColor Green
    exit 0
}

# 校验目标磁盘剩余空间（确保至少留有 MaximumSizeMB + 20 GiB 余量）
$driveLetter = $PageFilePath.Substring(0, 1).ToUpper()
$drive = Get-PSDrive -Name $driveLetter
$freeMB = [math]::Floor($drive.Free / 1MB)
$needMB = $MaximumSizeMB + 20480
if ($freeMB -lt $needMB) {
    Write-Error "磁盘 ${driveLetter}: 剩余空间仅 $freeMB MB，小于安全要求 $needMB MB（最大页文件 + 20 GiB 安全余量），已中止。"
    exit 1
}

Write-Host "准备配置页面文件：$PageFilePath | 初始=$InitialSizeMB MB (24 GiB) | 最大=$MaximumSizeMB MB (48 GiB) | 当前 ${driveLetter}: 可用 $freeMB MB"

# 关闭自动托管并写入新页面文件上限
Set-CimInstance -InputObject $cs -Property @{ AutomaticManagedPagefile = $false }

$existing = Get-CimInstance Win32_PageFileSetting | Where-Object { $_.Name -ieq $PageFilePath }
if ($existing) {
    Set-CimInstance -InputObject $existing -Property @{
        InitialSize = $InitialSizeMB
        MaximumSize = $MaximumSizeMB
    }
} else {
    New-CimInstance -ClassName Win32_PageFileSetting -Property @{
        Name        = $PageFilePath
        InitialSize = $InitialSizeMB
        MaximumSize = $MaximumSizeMB
    } | Out-Null
}

Write-Host "`n当前已写入的页面文件配置（重启 Windows 后生效，不会强制自动重启）：" -ForegroundColor Green
Get-CimInstance Win32_PageFileSetting | Select-Object Name, InitialSize, MaximumSize | Format-Table -AutoSize
Write-Host "提示：重启后整机 Commit Limit 将由约 49 GiB 提升至约 79 GiB，日常不写盘零性能开销。"
