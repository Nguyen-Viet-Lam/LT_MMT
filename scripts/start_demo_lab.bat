@echo off
cd /d "%~dp0\.."
echo Starting Lab Simulator (8 virtual workstations)...
python -m simulator.simulate_lab --count 8 %*
pause

