import json
import csv
from io import BytesIO, StringIO
from fastapi import APIRouter, Depends, HTTPException, status, Response
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from typing import List

from ..database import get_db
from ..models import User, ThreatScan, ThreatReport, ActivityLog, Role
from ..schemas import ReportOut, ReportUpdateStatus
from ..core.security import get_current_user, require_admin_or_superadmin, require_any_role

# Import ReportLab for PDF generation
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle

router = APIRouter(prefix="/api/reports", tags=["Threat Reports"])

@router.get("", response_model=List[ReportOut])
def get_reports(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    user_role = db.query(Role).filter(Role.id == current_user.role_id).first()
    
    if user_role and user_role.name in ["Admin", "Super Admin"]:
        # Admins see all threat reports
        reports = db.query(ThreatReport).order_by(ThreatReport.created_at.desc()).all()
    else:
        # Standard users see reports for their scans only
        reports = db.query(ThreatReport).join(ThreatScan).filter(ThreatScan.user_id == current_user.id).order_by(ThreatReport.created_at.desc()).all()
        
    # Format and parse fields
    formatted_reports = []
    for r in reports:
        formatted_reports.append(_format_report(r))
    return formatted_reports

@router.get("/{report_id}", response_model=ReportOut)
def get_report_by_id(report_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    report = db.query(ThreatReport).filter(ThreatReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Threat report not found.")
        
    user_role = db.query(Role).filter(Role.id == current_user.role_id).first()
    if user_role.name not in ["Admin", "Super Admin"] and report.scan.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="Not authorized to view this report.")
        
    return _format_report(report)

@router.patch("/{report_id}/status", response_model=ReportOut)
def update_report_status(
    report_id: int, 
    payload: ReportUpdateStatus, 
    db: Session = Depends(get_db), 
    current_user: User = Depends(require_admin_or_superadmin)
):
    report = db.query(ThreatReport).filter(ThreatReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Threat report not found.")
        
    status_lower = payload.status.lower()
    if status_lower not in ['open', 'in_progress', 'resolved', 'ignored']:
        raise HTTPException(status_code=400, detail="Invalid status value. Choose: open, in_progress, resolved, ignored.")
        
    report.status = status_lower
    
    # Audit log
    audit = ActivityLog(
        user_id=current_user.id,
        action="Report Status Updated",
        details=f"Report ID {report_id} status updated to {status_lower.upper()}."
    )
    db.add(audit)
    db.commit()
    db.refresh(report)
    
    return _format_report(report)

@router.get("/{report_id}/pdf")
def download_pdf(report_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    report = db.query(ThreatReport).filter(ThreatReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Threat report not found.")
        
    user_role = db.query(Role).filter(Role.id == current_user.role_id).first()
    if user_role.name not in ["Admin", "Super Admin"] and report.scan.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="Not authorized to download this report.")
        
    # Compile text details
    try:
        explanations = json.loads(report.ai_explanation)
    except:
        explanations = [report.ai_explanation]
        
    try:
        recommendations = json.loads(report.recommendations)
    except:
        recommendations = [report.recommendations]
        
    # Generate PDF buffer
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40
    )
    
    # Styles
    styles = getSampleStyleSheet()
    
    title_style = ParagraphStyle(
        'TitleStyle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.HexColor('#06B6D4'), # Cyan
        spaceAfter=15
    )
    
    section_title_style = ParagraphStyle(
        'SectionTitle',
        parent=styles['Heading2'],
        fontSize=14,
        textColor=colors.HexColor('#3B82F6'), # Blue
        spaceBefore=15,
        spaceAfter=8
    )
    
    normal_style = ParagraphStyle(
        'NormalStyle',
        parent=styles['Normal'],
        fontSize=10,
        textColor=colors.HexColor('#0F172A'), # Dark Slate
        spaceAfter=6
    )
    
    bullet_style = ParagraphStyle(
        'BulletStyle',
        parent=styles['Normal'],
        fontSize=10,
        textColor=colors.HexColor('#1E293B'),
        leftIndent=15,
        firstLineIndent=-10,
        spaceAfter=4
    )
    
    story = []
    
    # Header
    story.append(Paragraph("SENTINEL AI - INCIDENT REPORT", title_style))
    story.append(Paragraph("Enterprise-Grade Cybersecurity Threat Detection Platform", normal_style))
    story.append(Spacer(1, 10))
    
    # General Info Table
    severity_colors = {
        'safe': colors.HexColor('#10B981'),
        'low': colors.HexColor('#3B82F6'),
        'medium': colors.HexColor('#F59E0B'),
        'high': colors.HexColor('#EF4444'),
        'critical': colors.HexColor('#B91C1C')
    }
    
    table_data = [
        [Paragraph("<b>Report Target:</b>", normal_style), Paragraph(report.scan.scan_target, normal_style)],
        [Paragraph("<b>Scan Type:</b>", normal_style), Paragraph(report.scan.scan_type.upper(), normal_style)],
        [Paragraph("<b>Threat Score:</b>", normal_style), Paragraph(f"{report.scan.threat_score}%", normal_style)],
        [Paragraph("<b>Risk Severity:</b>", normal_style), Paragraph(f"<font color='{severity_colors.get(report.scan.risk_level, colors.black)}'><b>{report.scan.risk_level.upper()}</b></font>", normal_style)],
        [Paragraph("<b>Incident Status:</b>", normal_style), Paragraph(report.status.upper(), normal_style)],
        [Paragraph("<b>Identified Category:</b>", normal_style), Paragraph(report.scan.category.name if report.scan.category else "Unclassified", normal_style)],
        [Paragraph("<b>Scan Datetime:</b>", normal_style), Paragraph(report.scan.created_at.strftime('%Y-%m-%d %H:%M:%S'), normal_style)]
    ]
    
    meta_table = Table(table_data, colWidths=[120, 400])
    meta_table.setStyle(TableStyle([
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#CBD5E1')),
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#F1F5F9')),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(meta_table)
    story.append(Spacer(1, 15))
    
    # Description
    story.append(Paragraph("Threat Overview & Description", section_title_style))
    story.append(Paragraph(report.description, normal_style))
    story.append(Spacer(1, 10))
    
    # Explainable AI
    story.append(Paragraph("Explainable AI (XAI) Diagnosis", section_title_style))
    story.append(Paragraph("The Sentinel AI machine learning engine identified the threat based on the following specific indicators:", normal_style))
    for exp in explanations:
        story.append(Paragraph(f"• {exp}", bullet_style))
    story.append(Spacer(1, 10))
    
    # Recommendations / Playbook
    story.append(Paragraph("Security Analyst Guided Response Actions", section_title_style))
    story.append(Paragraph("Execute the following security containment playbook immediately:", normal_style))
    for idx, rec in enumerate(recommendations, 1):
        story.append(Paragraph(f"<b>Step {idx}:</b> {rec}", bullet_style))
        
    # Build Document
    doc.build(story)
    
    # Return stream
    buffer.seek(0)
    
    headers = {
        'Content-Disposition': f'attachment; filename="sentinel_report_{report_id}.pdf"'
    }
    return Response(buffer.getvalue(), media_type="application/pdf", headers=headers)

@router.get("/{report_id}/csv")
def download_csv(report_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    report = db.query(ThreatReport).filter(ThreatReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Threat report not found.")
        
    user_role = db.query(Role).filter(Role.id == current_user.role_id).first()
    if user_role.name not in ["Admin", "Super Admin"] and report.scan.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="Not authorized to download this report.")
        
    # Compile CSV string
    f = StringIO()
    writer = csv.writer(f)
    
    # Headers
    writer.writerow(["Sentinel AI Security Incident Export"])
    writer.writerow([])
    writer.writerow(["Report ID", report.id])
    writer.writerow(["Incident Status", report.status])
    writer.writerow(["Threat Target", report.scan.scan_target])
    writer.writerow(["Scan Type", report.scan.scan_type])
    writer.writerow(["Threat Score", f"{report.scan.threat_score}%"])
    writer.writerow(["Risk Level", report.scan.risk_level])
    writer.writerow(["Threat Category", report.scan.category.name if report.scan.category else "N/A"])
    writer.writerow(["Timestamp", report.scan.created_at])
    writer.writerow(["Incident Title", report.title])
    writer.writerow(["Overview", report.description])
    
    try:
        explanations = json.loads(report.ai_explanation)
        writer.writerow(["AI Explanations", "; ".join(explanations)])
    except:
        writer.writerow(["AI Explanations", report.ai_explanation])
        
    try:
        recommendations = json.loads(report.recommendations)
        writer.writerow(["Action Playbook", "; ".join(recommendations)])
    except:
        writer.writerow(["Action Playbook", report.recommendations])
        
    f.seek(0)
    
    headers = {
        'Content-Disposition': f'attachment; filename="sentinel_report_{report_id}.csv"'
    }
    return Response(f.getvalue(), media_type="text/csv", headers=headers)


def _format_report(r: ThreatReport) -> dict:
    # Safely load JSON details
    try:
        details_dict = json.loads(r.scan.details) if r.scan.details else {'xai': {'explanations': [], 'feature_weights': {}}, 'playbook': []}
    except:
        details_dict = {'xai': {'explanations': [], 'feature_weights': {}}, 'playbook': []}
        
    category_name = r.scan.category.name if r.scan.category else "Unclassified"
    
    return {
        'id': r.id,
        'scan_id': r.scan_id,
        'title': r.title,
        'description': r.description,
        'ai_explanation': r.ai_explanation,
        'recommendations': r.recommendations,
        'status': r.status,
        'created_at': r.created_at,
        'updated_at': r.updated_at,
        'scan': {
            'id': r.scan.id,
            'scan_type': r.scan.scan_type,
            'scan_target': r.scan.scan_target,
            'threat_score': r.scan.threat_score,
            'risk_level': r.scan.risk_level,
            'threat_category': category_name,
            'xai_explanation': details_dict.get('xai', {}),
            'playbook': details_dict.get('playbook', []),
            'created_at': r.scan.created_at
        }
    }


@router.get("/compiled/{report_id}/pdf")
def download_compiled_pdf(report_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    from sqlalchemy import text
    
    # Fetch report metadata from reports table
    query = text("SELECT * FROM reports WHERE id = :id AND is_archived = 0")
    report = db.execute(query, {"id": report_id}).fetchone()
    if not report:
        raise HTTPException(status_code=404, detail="Compiled report not found.")
        
    # Query database stats to include in report
    total_scans = db.execute(text("SELECT COUNT(*) FROM threat_scans")).scalar() or 0
    critical_scans = db.execute(text("SELECT COUNT(*) FROM threat_scans WHERE risk_level = 'critical'")).scalar() or 0
    high_scans = db.execute(text("SELECT COUNT(*) FROM threat_scans WHERE risk_level = 'high'")).scalar() or 0
    medium_scans = db.execute(text("SELECT COUNT(*) FROM threat_scans WHERE risk_level = 'medium'")).scalar() or 0
    low_scans = db.execute(text("SELECT COUNT(*) FROM threat_scans WHERE risk_level = 'low'")).scalar() or 0
    safe_scans = db.execute(text("SELECT COUNT(*) FROM threat_scans WHERE risk_level = 'safe'")).scalar() or 0
    
    # Generate PDF buffer
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=40
    )
    
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        'TitleStyle',
        parent=styles['Heading1'],
        fontSize=22,
        textColor=colors.HexColor('#06B6D4'),
        spaceAfter=15
    )
    
    section_title_style = ParagraphStyle(
        'SectionTitle',
        parent=styles['Heading2'],
        fontSize=14,
        textColor=colors.HexColor('#3B82F6'),
        spaceBefore=15,
        spaceAfter=8
    )
    
    normal_style = ParagraphStyle(
        'NormalStyle',
        parent=styles['Normal'],
        fontSize=10,
        textColor=colors.HexColor('#0F172A'),
        spaceAfter=6
    )
    
    story = []
    
    # Header
    story.append(Paragraph(f"SENTINEL AI - COMPILED {report.category.upper()} REPORT", title_style))
    story.append(Paragraph(f"<b>Report Name:</b> {report.name}", normal_style))
    story.append(Paragraph(f"<b>Category:</b> {report.category}", normal_style))
    story.append(Paragraph(f"<b>Generated On:</b> {report.generated_on}", normal_style))
    story.append(Spacer(1, 15))
    
    # Analytics section
    story.append(Paragraph("Enterprise Security Scan Summary", section_title_style))
    story.append(Paragraph("Below is the aggregated summary of threats detected and scans analyzed across the Sentinel AI platform.", normal_style))
    story.append(Spacer(1, 10))
    
    table_data = [
        [Paragraph("<b>Metric</b>", normal_style), Paragraph("<b>Count</b>", normal_style)],
        [Paragraph("Total Scans Processed", normal_style), Paragraph(str(total_scans), normal_style)],
        [Paragraph("Critical Severity Threats", normal_style), Paragraph(f"<font color='red'><b>{critical_scans}</b></font>", normal_style)],
        [Paragraph("High Severity Threats", normal_style), Paragraph(f"<font color='orange'><b>{high_scans}</b></font>", normal_style)],
        [Paragraph("Medium Severity Threats", normal_style), Paragraph(f"<font color='yellow'><b>{medium_scans}</b></font>", normal_style)],
        [Paragraph("Low Severity Threats", normal_style), Paragraph(f"<font color='blue'><b>{low_scans}</b></font>", normal_style)],
        [Paragraph("Safe / Clean Scans", normal_style), Paragraph(f"<font color='green'><b>{safe_scans}</b></font>", normal_style)]
    ]
    
    stats_table = Table(table_data, colWidths=[260, 260])
    stats_table.setStyle(TableStyle([
        ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#CBD5E1')),
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#E2E8F0')),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(stats_table)
    story.append(Spacer(1, 15))
    
    story.append(Paragraph("System Recommendation", section_title_style))
    story.append(Paragraph("1. Maintain vigilance and enforce multi-factor authentication (MFA) across all administrative portals.", normal_style))
    story.append(Paragraph("2. Continuously audit and block identified malicious targets (URLs and Phishing Emails).", normal_style))
    
    doc.build(story)
    buffer.seek(0)
    
    headers = {
        'Content-Disposition': f'attachment; filename="sentinel_compiled_{report_id}.pdf"'
    }
    return Response(buffer.getvalue(), media_type="application/pdf", headers=headers)

@router.get("/compiled/{report_id}/csv")
def download_compiled_csv(report_id: int, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    from sqlalchemy import text
    
    # Fetch report metadata
    query = text("SELECT * FROM reports WHERE id = :id AND is_archived = 0")
    report = db.execute(query, {"id": report_id}).fetchone()
    if not report:
        raise HTTPException(status_code=404, detail="Compiled report not found.")
        
    # Query database stats
    total_scans = db.execute(text("SELECT COUNT(*) FROM threat_scans")).scalar() or 0
    critical_scans = db.execute(text("SELECT COUNT(*) FROM threat_scans WHERE risk_level = 'critical'")).scalar() or 0
    high_scans = db.execute(text("SELECT COUNT(*) FROM threat_scans WHERE risk_level = 'high'")).scalar() or 0
    medium_scans = db.execute(text("SELECT COUNT(*) FROM threat_scans WHERE risk_level = 'medium'")).scalar() or 0
    low_scans = db.execute(text("SELECT COUNT(*) FROM threat_scans WHERE risk_level = 'low'")).scalar() or 0
    safe_scans = db.execute(text("SELECT COUNT(*) FROM threat_scans WHERE risk_level = 'safe'")).scalar() or 0
    
    # Compile CSV string
    f = StringIO()
    writer = csv.writer(f)
    
    writer.writerow(["Sentinel AI Compiled Security Report"])
    writer.writerow([])
    writer.writerow(["Report ID", report.id])
    writer.writerow(["Report Name", report.name])
    writer.writerow(["Category", report.category])
    writer.writerow(["Format", report.format])
    writer.writerow(["Generated On", report.generated_on])
    writer.writerow([])
    writer.writerow(["Platform Threat Metrics Summary"])
    writer.writerow(["Metric", "Value"])
    writer.writerow(["Total Scans Processed", total_scans])
    writer.writerow(["Critical Severity Threats", critical_scans])
    writer.writerow(["High Severity Threats", high_scans])
    writer.writerow(["Medium Severity Threats", medium_scans])
    writer.writerow(["Low Severity Threats", low_scans])
    writer.writerow(["Safe Scans", safe_scans])
    
    f.seek(0)
    
    headers = {
        'Content-Disposition': f'attachment; filename="sentinel_compiled_{report_id}.csv"'
    }
    return Response(f.getvalue(), media_type="text/csv", headers=headers)
