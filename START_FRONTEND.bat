@echo off
cd /d "%~dp0frontend"
start "InvoiceVision Frontend" cmd /k "python -m http.server 5500"
timeout /t 2 >nul
start http://127.0.0.1:5500
