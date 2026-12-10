from datetime import date, datetime
from typing import Any
import re

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(title="InvoiceVision API", version="1.0.0", description="Invoice text extraction and validation API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5500", "http://localhost:5500", "http://127.0.0.1:8000", "http://localhost:8000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ExtractRequest(BaseModel):
    text: str = Field(min_length=1, max_length=200_000)

class InvoiceData(BaseModel):
    vendor_name: str | None = None
    invoice_number: str | None = None
    invoice_date: str | None = None
    due_date: str | None = None
    subtotal: float | None = None
    cgst: float | None = None
    sgst: float | None = None
    igst: float | None = None
    total_amount: float | None = None
    currency: str = "INR"
    gstin: str | None = None
    items: list[dict[str, Any]] = Field(default_factory=list)

class ValidateRequest(InvoiceData):
    pass


def amount_on_line(lines: list[str], pattern: str, exclude: str | None = None) -> float | None:
    for line in lines:
        if re.search(pattern, line, re.I) and not (exclude and re.search(exclude, line, re.I)):
            values = re.findall(r"\d[\d,]*(?:\.\d{1,2})?", line)
            if values:
                try:
                    return float(values[-1].replace(",", ""))
                except ValueError:
                    pass
    return None


def parse_date(text: str) -> str | None:
    match = re.search(r"\b(\d{1,2})[/.\-](\d{1,2})[/.\-](\d{2,4})\b", text)
    if not match:
        iso = re.search(r"\b(\d{4})-(\d{1,2})-(\d{1,2})\b", text)
        if iso:
            try:
                return date(int(iso[1]), int(iso[2]), int(iso[3])).isoformat()
            except ValueError:
                return None
        return None
    a, b, y = map(int, match.groups())
    y = y + 2000 if y < 100 else y
    # Indian invoice convention: dd/mm/yyyy.
    try:
        return date(y, b, a).isoformat()
    except ValueError:
        try:
            return date(y, a, b).isoformat()
        except ValueError:
            return None


def extract_invoice(text: str) -> dict[str, Any]:
    lines = [re.sub(r"\s+", " ", line).strip() for line in text.splitlines() if line.strip()]
    raw = "\n".join(lines)
    number = re.search(r"(?:invoice|inv|bill)\s*(?:no|number|#)?\s*[:\-#.]?\s*([A-Z0-9][A-Z0-9/_\-]{2,24})", raw, re.I)
    date_line = next((line for line in lines if re.search(r"invoice\s*date|date\s*of\s*invoice|bill\s*date|\bdated\b", line, re.I)), "")
    due_line = next((line for line in lines if re.search(r"due\s*date|payment\s*due|due\s*on", line, re.I)), "")
    vendor_line = next((line for line in lines if re.match(r"(?:vendor|supplier|seller|from|billed by)\s*[:\-]", line, re.I)), None)
    vendor = re.sub(r"^(?:vendor|supplier|seller|from|billed by)\s*[:\-]\s*", "", vendor_line, flags=re.I) if vendor_line else None
    if not vendor:
        vendor = next((line for line in lines[:10] if len(line) >= 3 and not re.search(r"invoice|tax invoice|gstin|\bdate\b", line, re.I) and not line[0].isdigit()), None)
    gstin = re.search(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][0-9A-Z]Z[0-9A-Z]\b", raw)
    subtotal = amount_on_line(lines, r"sub\s*-?total|taxable\s*value|net\s*amount|amount\s*before\s*tax", r"grand|total amount")
    cgst = amount_on_line(lines, r"\bcgst\b|central\s*gst")
    sgst = amount_on_line(lines, r"\bsgst\b|state\s*gst|utgst")
    igst = amount_on_line(lines, r"\bigst\b|integrated\s*gst")
    total = amount_on_line(lines, r"grand\s*total|total\s*amount\s*payable|amount\s*payable|invoice\s*total")
    if total is None:
        total = amount_on_line(lines, r"^\s*total\b", r"sub\s*-?total|cgst|sgst|igst|tax")
    currency = "USD" if "$" in raw or re.search(r"\bUSD\b", raw, re.I) else "EUR" if "€" in raw else "INR"
    return {
        "vendor_name": vendor[:100] if vendor else None,
        "invoice_number": number.group(1).upper() if number else None,
        "invoice_date": parse_date(date_line) if date_line else parse_date(raw),
        "due_date": parse_date(due_line) if due_line else None,
        "subtotal": subtotal, "cgst": cgst, "sgst": sgst, "igst": igst,
        "total_amount": total, "currency": currency,
        "gstin": gstin.group(0) if gstin else None, "items": [],
    }


def validate_invoice(inv: dict[str, Any]) -> dict[str, Any]:
    checks: list[dict[str, str]] = []
    def add(status: str, message: str) -> None:
        checks.append({"status": status, "message": message})
    if not inv.get("vendor_name"):
        add("fail", "Vendor name is missing.")
    if not inv.get("invoice_number"):
        add("fail", "Invoice number is missing.")
    if not inv.get("invoice_date"):
        add("fail", "Invoice date is missing or could not be parsed.")
    else:
        try:
            inv_date = date.fromisoformat(inv["invoice_date"])
            if inv_date > date.today(): add("fail", "Invoice date is in the future.")
            else: add("ok", "Invoice date is within a valid range.")
        except ValueError:
            add("fail", "Invoice date is not a valid ISO date.")
    if not inv.get("due_date"):
        add("warn", "No due date found — payment status defaults to pending.")
    elif inv.get("invoice_date"):
        try:
            if date.fromisoformat(inv["due_date"]) < date.fromisoformat(inv["invoice_date"]):
                add("fail", "Due date is earlier than the invoice date.")
            else: add("ok", "Due date is after the invoice date.")
        except ValueError: add("fail", "Due date is invalid.")
    tax = sum(float(inv.get(k) or 0) for k in ("cgst", "sgst", "igst"))
    if not tax: add("warn", "No GST components found — confirm tax applicability.")
    subtotal, total = inv.get("subtotal"), inv.get("total_amount")
    if subtotal is not None and total is not None:
        expected = round(float(subtotal) + tax, 2)
        if abs(expected - float(total)) > max(1, expected * .01):
            add("fail", f"Total does not reconcile with subtotal + GST (expected {expected:.2f}).")
        else: add("ok", "Total reconciles with subtotal + GST.")
    elif total is None: add("fail", "Total amount is missing.")
    fails = sum(c["status"] == "fail" for c in checks)
    warns = sum(c["status"] == "warn" for c in checks)
    return {"status": "invalid" if fails else "review" if warns else "valid", "fails": fails, "warns": warns, "checks": checks}

@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "InvoiceVision API", "version": "1.0.0"}

@app.post("/api/extract")
def extract(request: ExtractRequest) -> dict[str, Any]:
    return {"success": True, "data": extract_invoice(request.text)}

@app.post("/api/validate")
def validate(request: ValidateRequest) -> dict[str, Any]:
    return validate_invoice(request.model_dump())
