@echo off
cd /d "%~dp0"
python -m pip install -r requirements.txt
python make_icon.py
python -m PyInstaller --noconfirm --onefile --windowed --name Superdesk --icon icon.ico superdesk.py
echo.
echo Build finished: dist\Superdesk.exe
pause
