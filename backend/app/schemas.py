from pydantic import BaseModel, EmailStr, Field
from typing import List, Optional, Dict, Any
from datetime import datetime

# -------------------------------------------------------------------------
# Authentication & Tokens
# -------------------------------------------------------------------------
class Token(BaseModel):
    access_token: str
    token_type: str
    role: str
    username: str

class TokenData(BaseModel):
    username: Optional[str] = None
    role: Optional[str] = None

# -------------------------------------------------------------------------
# Roles
# -------------------------------------------------------------------------
class RoleBase(BaseModel):
    name: str
    description: Optional[str] = None

class RoleOut(RoleBase):
    id: int

    class Config:
        from_attributes = True

# -------------------------------------------------------------------------
# Users
# -------------------------------------------------------------------------
class UserBase(BaseModel):
    username: str
    email: EmailStr

class UserRegister(UserBase):
    password: str = Field(..., min_length=6)

class UserLogin(BaseModel):
    username: str
    password: str

class UserCreate(UserBase):
    password: str
    role_id: int

class UserUpdate(BaseModel):
    email: Optional[EmailStr] = None
    password: Optional[str] = None
    role_id: Optional[int] = None

class UserOut(UserBase):
    id: int
    role_id: int
    role: Optional[RoleOut] = None
    created_at: datetime

    class Config:
        from_attributes = True

class AdminProfileOut(BaseModel):
    department: str

    class Config:
        from_attributes = True

class UserProfileOut(UserOut):
    admin_profile: Optional[AdminProfileOut] = None

    class Config:
        from_attributes = True

# -------------------------------------------------------------------------
# Threat Scans & Reports
# -------------------------------------------------------------------------
class URLScanRequest(BaseModel):
    url: str

class EmailScanRequest(BaseModel):
    email_text: str

class FileScanRequest(BaseModel):
    filename: str

class ThreatCategoryOut(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    severity_level: str

    class Config:
        from_attributes = True

class ScanResponse(BaseModel):
    id: int
    scan_type: str
    scan_target: str
    threat_score: int
    risk_level: str
    threat_category: str
    xai_explanation: Dict[str, Any]
    playbook: List[Dict[str, Any]]
    created_at: datetime

    class Config:
        from_attributes = True

class ReportOut(BaseModel):
    id: int
    scan_id: int
    title: str
    description: str
    ai_explanation: str
    recommendations: str
    status: str
    created_at: datetime
    updated_at: datetime
    scan: Optional[ScanResponse] = None

    class Config:
        from_attributes = True

class ReportUpdateStatus(BaseModel):
    status: str

# -------------------------------------------------------------------------
# Notifications
# -------------------------------------------------------------------------
class NotificationOut(BaseModel):
    id: int
    title: str
    message: str
    is_read: bool
    created_at: datetime

    class Config:
        from_attributes = True

# -------------------------------------------------------------------------
# System Logs & Settings
# -------------------------------------------------------------------------
class ActivityLogOut(BaseModel):
    id: int
    user_id: Optional[int] = None
    action: str
    ip_address: Optional[str] = None
    details: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True

class LoginHistoryOut(BaseModel):
    id: int
    ip_address: Optional[str] = None
    browser: Optional[str] = None
    login_status: bool
    login_time: datetime

    class Config:
        from_attributes = True

class SettingOut(BaseModel):
    id: int
    name: str
    value: str
    description: Optional[str] = None

    class Config:
        from_attributes = True

class SettingUpdate(BaseModel):
    value: str

# -------------------------------------------------------------------------
# AI Models management
# -------------------------------------------------------------------------
class AIModelOut(BaseModel):
    id: int
    name: str
    version: str
    accuracy: float
    status: str
    trained_at: datetime

    class Config:
        from_attributes = True

# -------------------------------------------------------------------------
# Analytics Out
# -------------------------------------------------------------------------
class DashboardSummaryOut(BaseModel):
    total_users: int
    total_scans: int
    total_safe: int
    blocked_threats: int
    high_risk_threats: int
    ai_accuracy: float
    system_health: str

class RecentThreatOut(BaseModel):
    id: int
    target: str
    type: str
    score: int
    risk: str
    time: datetime

class RecentActivityOut(BaseModel):
    id: int
    user: str
    action: str
    time: datetime

class RecentUserOut(BaseModel):
    id: int
    username: str
    email: str
    role: str
    time: datetime
