@echo off
rem RETools setup for cmd / PowerShell: Python 3.12 through the py launcher if it is there, else py -3, else python
where py >nul 2>nul || goto plain
py -3.12 -c "" >nul 2>nul || goto py3
py -3.12 "%~dp0setup.py" %*
exit /b
:py3
py -3 "%~dp0setup.py" %*
exit /b
:plain
python "%~dp0setup.py" %*
