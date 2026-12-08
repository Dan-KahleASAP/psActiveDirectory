@echo off
rem Starts the AD / DNS / DHCP admin tool without a console window.
start "" powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0ADAdminTool.ps1"
