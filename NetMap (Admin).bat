@echo off
REM Runs NetMap elevated (OS detection + MAC/vendor info with nmap)
powershell -NoProfile -Command "Start-Process python -Verb RunAs -ArgumentList '\"%~dp0netmap.py\"'"
