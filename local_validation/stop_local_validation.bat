@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\Ransomware_Analyzer_final\Ransomware_Analyzer_final\local_validation\stop_local_validation.ps1" -ProjectRoot "C:\Ransomware_Analyzer_final\Ransomware_Analyzer_final" -PidFile "C:\Ransomware_Analyzer_final\Ransomware_Analyzer_final\local_validation\server.pid"
if errorlevel 1 exit /b %ERRORLEVEL%
echo.
endlocal
