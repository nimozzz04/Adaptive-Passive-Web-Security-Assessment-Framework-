@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Ransomware_Analyzer_final\Ransomware_Analyzer_final\local_validation\start_local_validation.ps1" -ProjectRoot "C:\Ransomware_Analyzer_final\Ransomware_Analyzer_final" -PidFile "C:\Ransomware_Analyzer_final\Ransomware_Analyzer_final\local_validation\server.pid"
if errorlevel 1 exit /b %ERRORLEVEL%
endlocal
