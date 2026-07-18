import datetime
from sqlalchemy import Column, Integer, String, Boolean, Float, Text, Enum, ForeignKey, DateTime, TIMESTAMP
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from .database import Base

class Role(Base):
    __tablename__ = "roles"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(50), unique=True, nullable=False)
    description = Column(String(255), nullable=True)
    created_at = Column(TIMESTAMP, server_default=func.now())

    users = relationship("User", back_populates="role")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    email = Column(String(100), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role_id = Column(Integer, ForeignKey("roles.id"), nullable=False)
    created_at = Column(TIMESTAMP, server_default=func.now())
    updated_at = Column(TIMESTAMP, server_default=func.now(), onupdate=func.now())

    role = relationship("Role", back_populates="users")
    admin_profile = relationship("Admin", uselist=False, back_populates="user")
    scans = relationship("ThreatScan", back_populates="user")
    notifications = relationship("Notification", back_populates="user")
    logs = relationship("ActivityLog", back_populates="user")
    login_history = relationship("LoginHistory", back_populates="user")


class Admin(Base):
    __tablename__ = "admins"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    department = Column(String(100), nullable=False)
    created_at = Column(TIMESTAMP, server_default=func.now())

    user = relationship("User", back_populates="admin_profile")


class ThreatCategory(Base):
    __tablename__ = "threat_categories"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False)
    description = Column(Text, nullable=True)
    severity_level = Column(Enum('safe', 'low', 'medium', 'high', 'critical'), default='low')
    created_at = Column(TIMESTAMP, server_default=func.now())

    scans = relationship("ThreatScan", back_populates="category")


class ThreatScan(Base):
    __tablename__ = "threat_scans"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    scan_type = Column(Enum('url', 'email', 'file'), nullable=False)
    scan_target = Column(Text, nullable=False)
    threat_score = Column(Integer, nullable=False, default=0)
    risk_level = Column(Enum('safe', 'low', 'medium', 'high', 'critical'), default='safe')
    threat_category_id = Column(Integer, ForeignKey("threat_categories.id"), nullable=False)
    details = Column(Text, nullable=True) # JSON stored as Text
    created_at = Column(TIMESTAMP, server_default=func.now())

    user = relationship("User", back_populates="scans")
    category = relationship("ThreatCategory", back_populates="scans")
    report = relationship("ThreatReport", uselist=False, back_populates="scan")
    history_records = relationship("ScanHistory", back_populates="scan")


class ThreatReport(Base):
    __tablename__ = "threat_reports"

    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("threat_scans.id", ondelete="CASCADE"), unique=True, nullable=False)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    ai_explanation = Column(Text, nullable=False)
    recommendations = Column(Text, nullable=False)
    status = Column(Enum('open', 'in_progress', 'resolved', 'ignored'), default='open')
    created_at = Column(TIMESTAMP, server_default=func.now())
    updated_at = Column(TIMESTAMP, server_default=func.now(), onupdate=func.now())

    scan = relationship("ThreatScan", back_populates="report")


class ScanHistory(Base):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    scan_id = Column(Integer, ForeignKey("threat_scans.id", ondelete="CASCADE"), nullable=False)
    created_at = Column(TIMESTAMP, server_default=func.now())

    scan = relationship("ThreatScan", back_populates="history_records")


class ActivityLog(Base):
    __tablename__ = "activity_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(255), nullable=False)
    ip_address = Column(String(45), nullable=True)
    details = Column(Text, nullable=True)
    created_at = Column(TIMESTAMP, server_default=func.now())

    user = relationship("User", back_populates="logs")


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    title = Column(String(150), nullable=False)
    message = Column(Text, nullable=False)
    is_read = Column(Boolean, default=False)
    created_at = Column(TIMESTAMP, server_default=func.now())

    user = relationship("User", back_populates="notifications")


class AIModel(Base):
    __tablename__ = "ai_models"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False)
    version = Column(String(20), nullable=False)
    accuracy = Column(Float, nullable=False)
    status = Column(Enum('active', 'inactive'), default='inactive')
    trained_at = Column(TIMESTAMP, server_default=func.now())


class Setting(Base):
    __tablename__ = "settings"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False)
    value = Column(Text, nullable=False)
    description = Column(String(255), nullable=True)
    updated_at = Column(TIMESTAMP, server_default=func.now(), onupdate=func.now())


class LoginHistory(Base):
    __tablename__ = "login_history"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    ip_address = Column(String(45), nullable=True)
    browser = Column(String(150), nullable=True)
    login_status = Column(Boolean, default=True)
    login_time = Column(TIMESTAMP, server_default=func.now())

    user = relationship("User", back_populates="login_history")
