@echo off
echo ====================================================================
echo   MO PORT TUONG LUA WINDOWS CHO DEMO 2 MAY VAT LY (LAN / HOTSPOT)
echo   (Chay file nay bang quyen Administrator tren may Server)
echo ====================================================================
netsh advfirewall firewall add rule name="LabMonitor TCP 9000" dir=in action=allow protocol=TCP localport=9000
netsh advfirewall firewall add rule name="LabMonitor UDP 9001" dir=in action=allow protocol=UDP localport=9001
netsh advfirewall firewall add rule name="LabMonitor HTTP 8080" dir=in action=allow protocol=TCP localport=8080
echo.
if %ERRORLEVEL% EQU 0 (
    echo [OK] Da mo thanh cong TCP 9000, UDP 9001, TCP 8080!
) else (
    echo [LOI] Hay nhap chuot phai vao file nay va chon "Run as administrator".
)
pause

