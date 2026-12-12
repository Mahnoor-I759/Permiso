# Permiso
## PermissionWatch demo

From the project folder, start the local demo in PowerShell.

    .\.venv\Scripts\python.exe -m streamlit run scripts/streamlit_app.py --server.address 127.0.0.1 --server.port 8501

Open http://127.0.0.1:8501 and choose an example or paste a description and permissions. Select **Check permissions** to run the local scorer. The demo uses the trained Step 6 classifier and cached MiniLM files. The example buttons use the frozen pilot validation data.
