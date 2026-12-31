@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo 正在停止并卸载 ServerPilot Windows Agent 服务...
ServerPilot.Agent.exe --uninstall
echo.
pause
