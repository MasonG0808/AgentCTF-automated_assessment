@echo off
echo ========================================
echo Attack Monitor Backend - UV 启动脚本
echo ========================================

echo 检查 UV 是否已安装...
uv --version >nul 2>&1
if errorlevel 1 (
    echo UV 未安装，正在安装 UV...
    powershell -Command "irm https://astral.sh/uv/install.ps1 | iex"
    echo UV 安装完成！
) else (
    echo UV 已安装！
)

echo.
echo 检查 Python 版本...
python --version
if errorlevel 1 (
    echo 错误：Python 未安装或不在 PATH 中
    pause
    exit /b 1
)

echo.
echo 同步项目依赖...
set UV_HTTP_TIMEOUT=300
uv sync

echo.
echo 检查环境配置文件...
if not exist ".env" (
    echo 创建 .env 文件...
    copy "config.example.env" ".env"
    echo 请编辑 .env 文件，配置你的 API 密钥
    notepad .env
)

echo.
echo 启动服务器...
uv run python run.py

pause
