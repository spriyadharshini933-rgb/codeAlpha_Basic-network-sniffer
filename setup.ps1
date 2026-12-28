# Run this script from the project folder in PowerShell.
python -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Write-Host ""
Write-Host "Setup complete. Start the dashboard with: streamlit run app.py"
