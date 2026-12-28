@echo off
rem EaEasyClone 授权后台 一键启动
cd /d %~dp0
if "%EAEASY_PORT%"=="" set EAEASY_PORT=8000
if "%EAEASY_SECRET%"=="" set EAEASY_SECRET=change-me-please-32-chars-min
echo.
echo  EaEasy License Server  ->  http://127.0.0.1:%EAEASY_PORT%/admin
echo  default admin: admin / admin888   (change it!)
echo.
python app.py
pause
