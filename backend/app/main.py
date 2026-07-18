import os
import sys
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .database import engine, Base
from .routes import auth, scans, reports, analytics, users, ai, notifications, settings

# Ensure models are imported for metadata creation
from . import models

app = FastAPI(
    title="SENTINEL AI API",
    description="Enterprise-Grade AI-Powered Cybersecurity Threat Detection & Response Platform API",
    version="1.0.0"
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:3001"
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

# Include Routers
app.include_router(auth.router)
app.include_router(scans.router)
app.include_router(reports.router)
app.include_router(analytics.router)
app.include_router(users.router)
app.include_router(ai.router)
app.include_router(notifications.router)
app.include_router(settings.router)

@app.on_event("startup")
def startup_event():
    # 1. Initialize SQLAlchemy database schema if not present
    try:
        Base.metadata.create_all(bind=engine)
        print("Database schema verified/created.")
    except Exception as e:
        print(f"Warning: Database initialization skipped or failed. Ensure your MySQL server is running. Error: {e}")
        
    # 2. Check if AI Models are trained, run training script if not present
    ai_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "ai_model"))
    url_model = os.path.join(ai_dir, "url_model.joblib")
    email_model = os.path.join(ai_dir, "email_model.joblib")
    
    if not os.path.exists(url_model) or not os.path.exists(email_model):
        print("AI Models not found! Executing train_models.py...")
        try:
            train_script = os.path.join(ai_dir, "train_models.py")
            import subprocess
            subprocess.run([sys.executable, train_script], check=True)
            print("AI Models successfully initialized.")
        except Exception as ex:
            print(f"Error training AI models on startup: {ex}")

@app.get("/")
def read_root():
    return {
        "status": "online",
        "service": "Sentinel AI Security Core",
        "api_docs": "/docs"
    }
