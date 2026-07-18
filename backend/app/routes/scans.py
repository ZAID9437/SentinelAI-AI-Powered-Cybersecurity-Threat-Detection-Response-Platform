import sys
import os
import json
from fastapi import APIRouter, Depends, HTTPException, status, UploadFile, File, Form
from sqlalchemy.orm import Session
from typing import List, Optional

# Set system path to import ai_model from root
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))
from ai_model.predictor import ThreatPredictor

from ..database import get_db
from ..models import User, ThreatScan, ThreatCategory, ThreatReport, ScanHistory, ActivityLog, Notification
from ..schemas import URLScanRequest, EmailScanRequest, ScanResponse
from ..core.security import get_current_user, require_any_role

router = APIRouter(prefix="/api/scans", tags=["Threat Detection"])

# Instantiate the predictor
predictor = ThreatPredictor()

@router.post("/url", response_model=ScanResponse)
def scan_url(payload: URLScanRequest, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    url = payload.url
    if not url:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="URL target cannot be empty.")
        
    # ML Prediction
    pred = predictor.predict_url(url)
    
    # Save Scan
    db_scan = ThreatScan(
        user_id=current_user.id,
        scan_type="url",
        scan_target=url,
        threat_score=pred['threat_score'],
        risk_level=pred['risk_level'],
        threat_category_id=pred['threat_category_id'],
        details=json.dumps({
            'xai': pred['xai_explanation'],
            'playbook': pred['playbook']
        })
    )
    db.add(db_scan)
    db.commit()
    db.refresh(db_scan)
    
    # Save Report if Malicious (risk score > 20)
    if db_scan.risk_level != 'safe':
        db_report = ThreatReport(
            scan_id=db_scan.id,
            title=f"Flagged Phishing Domain Alert: {url[:50]}",
            description=f"Automated threat scanner flagged URL domain {url} with a Threat Score of {db_scan.threat_score}%.",
            ai_explanation=json.dumps(pred['xai_explanation']['explanations']),
            recommendations=json.dumps([item['desc'] for item in pred['playbook']])
        )
        db.add(db_report)
        
        # Notify admins and user
        notification = Notification(
            user_id=current_user.id,
            title="Threat Detected in URL Scan",
            message=f"Sentinel AI flagged target '{url[:50]}' as {db_scan.risk_level.upper()} Risk. Playbook initiated.",
            is_read=False
        )
        db.add(notification)
        
    # Save History Link
    history = ScanHistory(user_id=current_user.id, scan_id=db_scan.id)
    db.add(history)
    
    # Audit log
    audit = ActivityLog(
        user_id=current_user.id,
        action="URL Scan Executed",
        details=f"URL: {url[:80]} - Threat Score: {db_scan.threat_score}% - Level: {db_scan.risk_level}"
    )
    db.add(audit)
    
    db.commit()
    
    # Format response
    return _format_scan_response(db_scan, pred)

@router.post("/email", response_model=ScanResponse)
def scan_email(payload: EmailScanRequest, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    email_text = payload.email_text
    if not email_text:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email body content cannot be empty.")
        
    # ML Prediction
    pred = predictor.predict_email(email_text)
    
    # Save Scan
    db_scan = ThreatScan(
        user_id=current_user.id,
        scan_type="email",
        scan_target=email_text[:255] + "..." if len(email_text) > 255 else email_text,
        threat_score=pred['threat_score'],
        risk_level=pred['risk_level'],
        threat_category_id=pred['threat_category_id'],
        details=json.dumps({
            'xai': pred['xai_explanation'],
            'playbook': pred['playbook']
        })
    )
    db.add(db_scan)
    db.commit()
    db.refresh(db_scan)
    
    # Save Report if Malicious
    if db_scan.risk_level != 'safe':
        db_report = ThreatReport(
            scan_id=db_scan.id,
            title="Flagged Phishing Email Alert",
            description=f"Automated threat scanner flagged email body text with a Threat Score of {db_scan.threat_score}%.",
            ai_explanation=json.dumps(pred['xai_explanation']['explanations']),
            recommendations=json.dumps([item['desc'] for item in pred['playbook']])
        )
        db.add(db_report)
        
        # Notify
        notification = Notification(
            user_id=current_user.id,
            title="Threat Detected in Email Scan",
            message=f"Sentinel AI flagged email text as {db_scan.risk_level.upper()} Risk. Playbook initiated.",
            is_read=False
        )
        db.add(notification)
        
    # Save History Link
    history = ScanHistory(user_id=current_user.id, scan_id=db_scan.id)
    db.add(history)
    
    # Audit log
    audit = ActivityLog(
        user_id=current_user.id,
        action="Email Scan Executed",
        details=f"Email preview: {email_text[:50]}... - Threat Score: {db_scan.threat_score}% - Level: {db_scan.risk_level}"
    )
    db.add(audit)
    
    db.commit()
    
    return _format_scan_response(db_scan, pred)

@router.post("/file", response_model=ScanResponse)
async def scan_file(
    file: Optional[UploadFile] = File(None),
    filename: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    target_name = ""
    file_bytes = None
    
    if file:
        target_name = file.filename
        file_bytes = await file.read()
    elif filename:
        target_name = filename
    else:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No file uploaded or filename provided.")
        
    # Heuristic/ML Prediction
    pred = predictor.predict_file(target_name, file_bytes)
    
    # Save Scan
    db_scan = ThreatScan(
        user_id=current_user.id,
        scan_type="file",
        scan_target=target_name,
        threat_score=pred['threat_score'],
        risk_level=pred['risk_level'],
        threat_category_id=pred['threat_category_id'],
        details=json.dumps({
            'xai': pred['xai_explanation'],
            'playbook': pred['playbook']
        })
    )
    db.add(db_scan)
    db.commit()
    db.refresh(db_scan)
    
    # Save Report if Malicious
    if db_scan.risk_level != 'safe':
        db_report = ThreatReport(
            scan_id=db_scan.id,
            title=f"Flagged Malicious File Alert: {target_name}",
            description=f"Automated threat scanner flagged file {target_name} with a Threat Score of {db_scan.threat_score}%.",
            ai_explanation=json.dumps(pred['xai_explanation']['explanations']),
            recommendations=json.dumps([item['desc'] for item in pred['playbook']])
        )
        db.add(db_report)
        
        # Notify
        notification = Notification(
            user_id=current_user.id,
            title="Threat Detected in File Scan",
            message=f"Sentinel AI flagged file '{target_name}' as {db_scan.risk_level.upper()} Risk. Playbook initiated.",
            is_read=False
        )
        db.add(notification)
        
    # Save History Link
    history = ScanHistory(user_id=current_user.id, scan_id=db_scan.id)
    db.add(history)
    
    # Audit log
    audit = ActivityLog(
        user_id=current_user.id,
        action="File Scan Executed",
        details=f"File: {target_name} - Threat Score: {db_scan.threat_score}% - Level: {db_scan.risk_level}"
    )
    db.add(audit)
    
    db.commit()
    
    return _format_scan_response(db_scan, pred)

@router.get("/history", response_model=List[ScanResponse])
def get_scan_history(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    # Standard user sees only their history; Super Admin / Admin see all history
    from ..models import Role
    user_role = db.query(Role).filter(Role.id == current_user.role_id).first()
    
    if user_role and user_role.name in ["Admin", "Super Admin"]:
        scans = db.query(ThreatScan).order_by(ThreatScan.created_at.desc()).all()
    else:
        scans = db.query(ThreatScan).filter(ThreatScan.user_id == current_user.id).order_by(ThreatScan.created_at.desc()).all()
        
    responses = []
    for s in scans:
        try:
            details_dict = json.loads(s.details) if s.details else {'xai': {'explanations': [], 'feature_weights': {}}, 'playbook': []}
        except:
            details_dict = {'xai': {'explanations': [], 'feature_weights': {}}, 'playbook': []}
            
        category_name = s.category.name if s.category else "Safe"
        
        responses.append({
            'id': s.id,
            'scan_type': s.scan_type,
            'scan_target': s.scan_target,
            'threat_score': s.threat_score,
            'risk_level': s.risk_level,
            'threat_category': category_name,
            'xai_explanation': details_dict.get('xai', {}),
            'playbook': details_dict.get('playbook', []),
            'created_at': s.created_at
        })
    return responses

def _format_scan_response(s: ThreatScan, pred: dict):
    return {
        'id': s.id,
        'scan_type': s.scan_type,
        'scan_target': s.scan_target,
        'threat_score': s.threat_score,
        'risk_level': s.risk_level,
        'threat_category': pred['threat_category'],
        'xai_explanation': pred['xai_explanation'],
        'playbook': pred['playbook'],
        'created_at': s.created_at
    }
