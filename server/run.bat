@echo off
rem ailis 授权后台 一键启动
cd /d %~dp0
if "%AILIS_PORT%"=="" set AILIS_PORT=8000
if "%AILIS_SECRET%"=="" set AILIS_SECRET=change-me-please-32-chars-min
echo.
echo  ailis License Server  ->  http://127.0.0.1:%AILIS_PORT%/admin
echo  default admin: admin / admin888   (change it!)
echo.
python app.py
pause
