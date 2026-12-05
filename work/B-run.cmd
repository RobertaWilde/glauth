@echo off
rem UID 69529 acceptance entry point for the Windows feedback runner.
rem Runs the full bash verification inside the Ubuntu-26.04 WSL distro.

wsl.exe -d Ubuntu-26.04 --cd /home/dev/feedback/uid69529 --exec /bin/bash -lc "bash /home/dev/feedback/uid69529/work/verify.sh"
exit /b %errorlevel%
