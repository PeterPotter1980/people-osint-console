@echo off
setlocal
cd /d "%~dp0"
echo Starting People OSINT Web Console on http://127.0.0.1:8765 ...
python app.py %*
