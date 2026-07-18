# SENTINEL AI
### AI-Powered Cybersecurity Threat Detection & Response Platform

Sentinel AI is an enterprise-grade cybersecurity platform engineered to protect digital infrastructure by detecting, classifying, analyzing, and mitigating cyber threats in real-time. By utilizing custom Scikit-learn predictive classifiers, Explainable AI (XAI) feature analyses, and automated containment playbooks, the platform assists SOC analysts in responding to attack vectors.

This repository is built as a complete implementation for a national AI innovation competition.

---

## 📂 Project Architecture

The codebase follows clean enterprise layout practices, separating concerns across frontend interfaces, backend logic, and training pipelines:

```
sentinel-ai/
├── frontend/             # Next.js 15 App Router (React 19, TS, Tailwind CSS v4, Recharts)
├── backend/              # FastAPI REST API Engine (SQLAlchemy, JWT Security, PDF Exporters)
├── ai_model/             # Scikit-learn Classifiers (Phishing URL & Email classifiers, XAI)
├── database/             # MySQL Schema definitions and sample logs
│   └── sentinel_ai.sql   # SQL DB import schema compatible with phpMyAdmin
├── dataset/              # Training sets metadata
├── docs/                 # Platform APIs and user guide documentation
├── sentinel_ai.sql       # Copy of SQL DB import schema at root
└── README.md             # Project documentation (This file)
```

---

## 🛠️ Tech Stack & Dependencies

### Frontend
- **Framework**: Next.js 15 (App Router, React 19)
- **Styling**: Tailwind CSS v4 (Glassmorphism, custom dark colors)
- **Animations**: Framer Motion / CSS pulsing animations
- **Charts**: Recharts (Trends, Severity pie charts, category breakdowns)
- **Icons**: Lucide React

### Backend
- **Framework**: FastAPI (Python 3.10+)
- **ORM**: SQLAlchemy (connection pool pre-ping, declarative models)
- **Driver**: PyMySQL (MySQL connector)
- **Security**: JWT tokens (`python-jose`), bcrypt password hashing (`passlib`)
- **PDF Generation**: ReportLab document templates

### AI & Data
- **Libraries**: Scikit-learn, Pandas, NumPy, Joblib
- **Models**: Feature-engineered URL Logistic Regression and Email TF-IDF Naive Bayes

---

## 🚀 Installation & Local Deployment

### 1. Database Setup (MySQL)
1. Launch your MySQL server instance (e.g., via XAMPP, Docker, or native services).
2. Open **phpMyAdmin** (or any database GUI).
3. Create a new database named `sentinel_ai`.
4. Select the database and import the `sentinel_ai.sql` file located in the root or `database/` folder.
   - *This creates all tables (roles, users, threat scans, notifications, settings, logs) and seeds them with three default accounts.*

### 2. Backend Setup (FastAPI)
1. Open a terminal in the `./backend` directory.
2. Create a virtual environment and install the requirements:
   ```bash
   python -m venv venv
   # Windows:
   venv\Scripts\activate
   # Linux/Mac:
   source venv/bin/activate
   
   pip install -r requirements.txt
   ```
3. Update database credentials in the `./backend/.env` file if necessary:
   ```env
   DATABASE_URL=mysql+pymysql://username:password@localhost:3306/sentinel_ai
   ```
4. Start the backend server:
   ```bash
   uvicorn app.main:app --reload --port 8000
   ```
   - *Note: On startup, the backend automatically verifies database connections and executes `ai_model/train_models.py` to train and save the ML classifiers if they are not already present.*

### 3. Frontend Setup (Next.js)
1. Open a terminal in the `./frontend` directory.
2. Install npm dependencies:
   ```bash
   npm install
   ```
3. Start the local development web server:
   ```bash
   npm run dev
   ```
4. Open [http://localhost:3000](http://localhost:3000) in your web browser.

---

## 🔐 Credentials & Role-Based Access Control (RBAC)

The seeded MySQL database includes three pre-configured accounts representing distinct roles:

| Username | Password | Role | Permissions |
| :--- | :--- | :--- | :--- |
| `superadmin` | `SuperAdmin@123` | **Super Admin** | Retrain models, manage users/admins, edit settings, view analytics. |
| `admin` | `Admin@123` | **Admin** | Inspect reports, change incident status, view analytics, run scans. |
| `user` | `User@123` | **User** | Run URL/Email/File scans, view personal log history, download PDF. |

---

## 🧠 AI Module & Explainable AI (XAI) Details

### Phishing URL Classifier
Extracts structural elements from incoming links:
- **Numerical Features**: Total characters count, dots, slashes, dashes.
- **Flag features**: Presence of "@" redirection symbols, raw IP host routes.
- **Vocabulary features**: Suspicious keywords (e.g. login, verify, secure).
- **Explainability**: Extract coefficients to show operators which structural component most heavily contributed to a high threat score.

### Email Phishing Classifier
Ingests text bodies, converts them using a TF-IDF vectorizer, and runs a Multinomial Naive Bayes model:
- **Linguistic check**: Evaluates urgency words (e.g. "immediately", "expire", "action required") and prize traps (e.g. "won", "Walmart gift card").
- **Explainability**: Extracts high-ratio log probabilities of words to highlight malicious phrasing.

---

## 📋 Guided Response Playbooks

For every malicious indicator detected, Sentinel AI initiates a checklist mitigation plan:
1. **URL Incident**: Submits firewall DNS blocks, alerts recent visitors, and submits malicious reports to browsers blacklist feeds.
2. **Email Incident**: Quarantines matching subjects across Exchange servers, blocks sender SPF ranges, and revokes active user login tokens.
3. **File Incident**: Logical quarantining of host endpoints, wiping cached binaries, and uploading hashes to virus definitions networks.
