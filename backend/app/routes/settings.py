from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List

from ..database import get_db
from ..models import User, Setting, ActivityLog
from ..schemas import SettingOut, SettingUpdate
from ..core.security import get_current_user, require_admin_or_superadmin

router = APIRouter(prefix="/api/settings", tags=["Platform Settings"])

@router.get("", response_model=List[SettingOut])
def get_settings(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    configs = db.query(Setting).all()
    return configs

@router.put("/{setting_id}", response_model=SettingOut)
def update_setting(
    setting_id: int,
    payload: SettingUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin_or_superadmin)
):
    cfg = db.query(Setting).filter(Setting.id == setting_id).first()
    if not cfg:
        raise HTTPException(status_code=404, detail="Configuration setting not found.")
        
    old_value = cfg.value
    cfg.value = payload.value
    
    # Log activity
    audit = ActivityLog(
        user_id=current_user.id,
        action="Updated Platform Setting",
        details=f"Setting '{cfg.name}' changed from '{old_value}' to '{cfg.value}'"
    )
    db.add(audit)
    db.commit()
    db.refresh(cfg)
    return cfg
