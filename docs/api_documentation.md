# Sentinel AI REST API Documentation

The Sentinel AI backend is powered by FastAPI, delivering low-latency endpoints for user authentication, real-time machine learning threat predictions, and incident reports logging.

**Base URL**: `http://localhost:8000`  
**Interactive Swagger Docs**: [http://localhost:8000/docs](http://localhost:8000/docs)  
**Alternative Redoc**: [http://localhost:8000/redoc](http://localhost:8000/redoc)

---

## 🔐 1. Authentication Module

### Register Account
- **Route**: `POST /api/auth/register`
- **Access**: Public
- **Request Body**:
  ```json
  {
    "username": "operator1",
    "email": "operator1@company.com",
    "password": "StrongPassword123"
  }
  ```
- **Response** (`201 Created`):
  ```json
  {
    "id": 4,
    "username": "operator1",
    "email": "operator1@company.com",
    "role_id": 3,
    "created_at": "2026-07-08T00:00:00Z"
  }
  ```

### User Login (JWT generation)
- **Route**: `POST /api/auth/login`
- **Access**: Public
- **Request Body** (supports standard JSON or URL Form-encoded):
  ```json
  {
    "username": "superadmin",
    "password": "SuperAdmin@123"
  }
  ```
- **Response** (`200 OK`):
  ```json
  {
    "access_token": "eyJhbGciOiJIUzI1NiIsInR5...",
    "token_type": "bearer",
    "role": "Super Admin",
    "username": "superadmin"
  }
  ```

### Read Current Profile
- **Route**: `GET /api/auth/me`
- **Headers**: `Authorization: Bearer <token>`
- **Response** (`200 OK`):
  ```json
  {
    "id": 1,
    "username": "superadmin",
    "email": "superadmin@sentinelai.com",
    "role_id": 1,
    "created_at": "2026-07-08T00:00:00Z",
    "role": {
      "id": 1,
      "name": "Super Admin"
    }
  }
  ```

---

## 🛡️ 2. Threat Detection (Scanners)

*Note: All scanner endpoints require a valid JWT header (`Authorization: Bearer <token>`).*

### Scan URL Link
- **Route**: `POST /api/scans/url`
- **Request Body**:
  ```json
  {
    "url": "http://paypal-verify-account.com/login"
  }
  ```
- **Response**: Returns threat scores, Explainable AI weights, and playbooks.

### Scan Email Text
- **Route**: `POST /api/scans/email`
- **Request Body**:
  ```json
  {
    "email_text": "URGENT: Your account limit has been locked. Verify immediately."
  }
  ```

### Sandbox File Scanner
- **Route**: `POST /api/scans/file`
- **Request Body** (Multipart Form Data):
  - `file`: Binary file upload (Optional)
  - `filename`: Filename simulation string (Optional)

---

## 📋 3. Incident Reports & Exporters

### Fetch Incident Logs
- **Route**: `GET /api/reports`
- **Access**: Authenticated (Users see their logs; Admins/Super Admins see all logs)

### Update Incident Status
- **Route**: `PATCH /api/reports/{report_id}/status`
- **Access**: Admin or Super Admin
- **Request Body**:
  ```json
  {
    "status": "resolved"
  }
  ```

### Export PDF Security Report
- **Route**: `GET /api/reports/{report_id}/pdf`
- **Response**: Streams a custom security report PDF formatted using ReportLab.

### Export CSV Security Log
- **Route**: `GET /api/reports/{report_id}/csv`
- **Response**: Streams a downloadable incident spreadsheet.

---

## 📊 4. Metrics & Retraining Controls

### System Dashboard Counters
- **Route**: `GET /api/analytics/summary`

### Chart Aggregate Data
- **Route**: `GET /api/analytics/charts`

### List AI Classifiers Accuracies
- **Route**: `GET /api/ai/models`

### Trigger Classifiers Retraining
- **Route**: `POST /api/ai/retrain`
- **Access**: Admin or Super Admin
- **Response**: Spawns python training pipelines, updating accuracy weights.
