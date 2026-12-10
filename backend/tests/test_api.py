from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_health():
    response = client.get('/api/health')
    assert response.status_code == 200
    assert response.json()['status'] == 'ok'

def test_extract_invoice_text():
    response = client.post('/api/extract', json={'text': 'ABC Technologies Pvt Ltd\nInvoice No: INV-1045\nInvoice Date: 08/12/2026\nSubtotal: 10000\nCGST: 900\nSGST: 900\nGrand Total: 11800'})
    assert response.status_code == 200
    data = response.json()['data']
    assert data['invoice_number'] == 'INV-1045'
    assert data['total_amount'] == 11800

def test_validation_flags_missing_fields():
    response = client.post('/api/validate', json={'subtotal': 100, 'total_amount': 118})
    assert response.status_code == 200
    assert response.json()['status'] == 'invalid'
