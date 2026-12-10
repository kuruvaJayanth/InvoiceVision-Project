@echo off
cd /d "%~dp0"
start "InvoiceVision Backend" cmd /k "START_BACKEND.bat"
start "InvoiceVision Frontend" cmd /k "START_FRONTEND.bat"
