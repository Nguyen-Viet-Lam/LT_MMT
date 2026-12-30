@echo off
cd /d "%~dp0\.."
if not "%~1"=="" (
    python -m agent.agent %*
    pause
    exit /b %ERRORLEVEL%
)

echo ====================================================================
echo   LAB COMPUTER STATUS MONITOR - WORKSTATION AGENT
echo ====================================================================
set /p SERVER_IP="Nhap IP may Server (vd 192.168.1.80, Enter = 127.0.0.1): "
if "%SERVER_IP%"=="" set SERVER_IP=127.0.0.1

set /p MACHINE_ID="Nhap ma may tram (vd LAPTOP-02, Enter = tu dong): "
set /p LAB_ROOM="Nhap ten phong lab (Enter = LAB-A101): "
if "%LAB_ROOM%"=="" set LAB_ROOM=LAB-A101

echo.
if "%MACHINE_ID%"=="" (
    python -m agent.agent --server "%SERVER_IP%" --room "%LAB_ROOM%"
) else (
    python -m agent.agent --server "%SERVER_IP%" --room "%LAB_ROOM%" --id "%MACHINE_ID%"
)
pause
