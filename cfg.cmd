@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
python "%SCRIPT_DIR%config-confessions\scripts\cfg.py" %*
exit /b %ERRORLEVEL%
