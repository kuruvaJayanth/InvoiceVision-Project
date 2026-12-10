
# InvoiceVision

InvoiceVision is an invoice image/PDF processing application. The frontend is the original HTML/CSS/JavaScript application reorganized into separate files and served by Vite. The backend is a Python FastAPI service.

## Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open the URL printed by Vite (normally http://127.0.0.1:5173/).

Frontend files:
- `index.html` — page markup.
- `src/css/style.css` — styles.
- `src/js/app.js` — application JavaScript.

## Backend

Open a second terminal:

```powershell
cd backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python run.py
```

Backend: http://127.0.0.1:8000
API docs: http://127.0.0.1:8000/docs

## Current integration status

The frontend retains its original browser-side behavior and localStorage persistence. The FastAPI backend exposes its own health, extraction, and validation endpoints. The frontend is not yet wired to call those endpoints, and no SQL database has been added.

## Build

```powershell
cd frontend
npm run build
```
