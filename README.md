# InvoiceVision

**Intelligent invoice image processing.** Upload an invoice image or PDF, and InvoiceVision reads it, extracts the key fields, validates the numbers, flags duplicates and unusual values, and shows everything on a simple dashboard.

![Dashboard](docs/screenshots/dashboard.png)

---

## Why this project

Manual invoice handling is slow and error-prone. A single typo in an invoice number, date or amount can cause payment errors. InvoiceVision automates the routine work so people only review what actually needs attention.

## Features

- **Upload** invoice images (JPG, PNG) and PDFs, paste invoice text, or enter details manually
- **OCR** text extraction with Tesseract.js, and PDF rendering with PDF.js
- **Field extraction** for invoice number, vendor, dates, GSTIN and amounts
- **Validation** of mandatory fields, dates, subtotal, GST and total
- **Duplicate detection** using SHA-256 hash and bigram similarity
- **Anomaly detection** using Isolation Forest plus statistical rules
- **Dashboard** with live totals, monthly expenses, vendor-wise spending and paid vs pending
- **AI Assistant** (optional, via Gemini API) and **Reports**

> Extraction never invents values. Anything the system cannot read stays empty and is flagged for review.

## Output

### 1. Dashboard

Live metrics computed from the stored invoices.

![Dashboard](docs/screenshots/dashboard.png)

| Metric | Value |
|---|---|
| Total Invoices | 16 |
| Total Invoice Amount | ₹7,29,359.50 |
| Paid Amount | ₹63,363.50 |
| Pending Amount | ₹28,324.00 |
| Overdue Invoices | 8 (₹6,37,672.00 overdue) |
| Flagged Invoices | 3 (need manual review) |

**Monthly expenses** (invoice totals by month)

| Month | Total |
|---|---|
| Aug 2026 | ₹5.8L |
| Sep 2026 | ₹7.3k |
| Oct 2026 | ₹47.7k |
| Nov 2026 | ₹40.2k |
| Dec 2026 | ₹58.8k |

**Vendor-wise spending** (top vendors by invoiced value)

| Vendor | Total |
|---|---|
| Vertex Engineering Works | ₹5.7L |
| Nimbus Cloud Services | ₹56.6k |
| PixelCraft Studio | ₹36.8k |
| ABC Technologies Pvt Ltd | ₹23.9k |
| LogiTrans Logistics | ₹19.5k |
| Sharma Traders | ₹15.9k |

The dashboard also shows a paid vs pending view and a recent activity feed.

### 2. Upload Invoice

Scan an image or PDF, paste invoice text, or enter details manually. The side panel shows the six-step processing pipeline: Tesseract OCR, PDF rasterise, field extraction, validation, duplicates and anomalies.

![Upload](docs/screenshots/upload.png)

### 3. Anomaly Detection

Isolation Forest (60 trees) plus statistical rules, run over the 16 invoices in the training window. Each flagged invoice gets a risk score and a reason, and can be viewed or marked as reviewed.

![Anomaly Detection](docs/screenshots/anomaly-detection.png)

Example output:

| Invoice | Risk | Reason |
|---|---|---|
| Vertex Engineering Works (VEW/2026/19) | 70% | Amount ₹5,66,400.00 is 3.9σ above the average of ₹45,584.97 |
| Flagged record | 69% | Isolation Forest score 0.69 against 16 historical invoices |
| Flagged record | 69% | Isolation Forest score 0.69, and possible duplicate of 1 existing invoice |

> An anomaly is a signal for manual review, never an automatic fraud verdict.

### 4. Other pages

- **All Invoices:** searchable list of every stored invoice
- **Validation:** per-invoice check results (mandatory fields, dates, subtotal, GST, total)
- **AI Assistant:** ask questions about your invoices
- **Reports:** summaries of invoice data

## How it works

1. **Upload** an invoice image or PDF
2. **OCR** reads the text (Tesseract.js, PDF.js for PDF pages)
3. **Extraction** picks out fields using labels, regex and line-item geometry
4. **Validation** checks dates and `Total = Subtotal + CGST + SGST + IGST`
5. **Duplicate and anomaly checks** flag repeated or unusual invoices
6. **Dashboard** shows results, reports and items needing review

## Tech stack

| Layer | Technology |
|---|---|
| Frontend | HTML5, CSS3, JavaScript, Vite |
| OCR / PDF | Tesseract.js, PDF.js |
| Backend | Python, FastAPI |
| ML | Isolation Forest (anomaly detection) |
| Storage | Browser localStorage |
| Optional | Google Gemini API (AI Assistant) |

## Project structure

```
InvoiceVision-Project/
├── backend/            # FastAPI service
├── frontend/           # Vite app (index.html, src/css, src/js)
├── START_ALL.bat       # Start frontend and backend together (Windows)
├── START_BACKEND.bat
├── START_FRONTEND.bat
└── README.md
```

## Getting started

### Quick start (Windows)

Double-click `START_ALL.bat`.

### Manual setup

**Frontend**

```bash
cd frontend
npm install
npm run dev
```

Open [http://127.0.0.1:5173](http://127.0.0.1:5173).

**Backend** (in a second terminal)

```bash
cd backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python run.py
```

API: [http://127.0.0.1:8000](http://127.0.0.1:8000) · Docs: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

**Production build**

```bash
cd frontend
npm run build
```

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Check that the backend is running |
| POST | `/api/extract` | Extract structured fields from invoice text |
| POST | `/api/validate` | Validate the extracted invoice data |

## Current status

- Invoice records are stored in the browser's localStorage. There is no database yet.
- The FastAPI endpoints are available, but the frontend is not yet wired to call them. It currently runs its processing in the browser.
- OCR accuracy depends on image quality.

## Future scope

- PostgreSQL for secure, shared, permanent storage
- User authentication with role-based access
- Support for more invoice formats, languages and handwritten text
- Report export and accounting software integration
- Connect the frontend to the backend endpoints

## Author

**Kuruva Jayanth**
B.Tech CSE, Alliance University, Bengaluru
[GitHub](https://github.com/kuruvaJayanth)
