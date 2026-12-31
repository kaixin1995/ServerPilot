@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo 正在安装并启动 ServerPilot Windows Agent 开机自启服务...
ServerPilot.Agent.exe --install
echo.
pause
