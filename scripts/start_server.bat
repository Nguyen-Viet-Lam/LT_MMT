@echo off
cd /d "%~dp0\.."
echo Starting Lab Computer Status Monitor Server...
python -m server.main %*
pause

