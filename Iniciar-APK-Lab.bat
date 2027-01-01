@echo off
title APK Lab - Visor e Inspector Local
cd /d "%~dp0"
echo Iniciando APK Lab en http://127.0.0.1:8787 ...
python server.py
pause
