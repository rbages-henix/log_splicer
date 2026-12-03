@echo off
rem Log Splicer - lance l'application (fenetre dediee, sans console).
rem Glisser-deposer un ou plusieurs fichiers de logs sur ce .bat : ils sont analyses des l'ouverture.
setlocal
where pythonw >nul 2>nul
if not errorlevel 1 goto have_pythonw
where pyw >nul 2>nul
if not errorlevel 1 goto have_pyw
echo Python 3.8 ou superieur est requis ^(https://www.python.org/downloads/^).
pause
exit /b 1

:have_pythonw
start "" pythonw "%~dp0splice.py" --gui %*
exit /b 0

:have_pyw
start "" pyw -3 "%~dp0splice.py" --gui %*
exit /b 0
