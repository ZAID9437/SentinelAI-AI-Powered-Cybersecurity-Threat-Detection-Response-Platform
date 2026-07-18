from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List

from ..database import get_db
from ..models import User, Role, Admin, ActivityLog
from ..schemas import UserOut, UserCreate, UserUpdate, UserProfileOut
from ..core.security import get_current_user, require_superadmin, require_admin_or_superadmin, get_password_hash

router = APIRouter(prefix="/api/users", tags=["Users Management"])

@router.get("", response_model=List[UserOut])
def get_all_users(db: Session = Depends(get_db), current_user: User = Depends(require_admin_or_superadmin)):
    users = db.query(User).order_by(User.created_at.desc()).all()
    return users

@router.post("", response_model=UserProfileOut, status_code=status.HTTP_201_CREATED)
def create_user_by_admin(
    payload: UserCreate, 
    db: Session = Depends(get_db), 
    current_user: User = Depends(require_superadmin)
):
    # Only Super Admin can create other admins or users via admin dashboard
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status_code=400, detail="Username already exists.")
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=400, detail="Email already exists.")
        
    role = db.query(Role).filter(Role.id == payload.role_id).first()
    if not role:
        raise HTTPException(status_code=400, detail="Invalid Role ID selected.")
        
    new_user = User(
        username=payload.username,
        email=payload.email,
        password_hash=get_password_hash(payload.password),
        role_id=payload.role_id
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    
    # If role is Admin, create admin profile
    if role.name == "Admin":
        admin_prof = Admin(user_id=new_user.id, department="System Administration")
        db.add(admin_prof)
        
    # Log activity
    audit = ActivityLog(
        user_id=current_user.id,
        action="Created User Account",
        details=f"Admin created username: {new_user.username} with Role: {role.name}"
    )
    db.add(audit)
    db.commit()
    db.refresh(new_user)
    
    return new_user

@router.patch("/profile", response_model=UserProfileOut)
def update_own_profile(
    payload: UserUpdate, 
    db: Session = Depends(get_db), 
    current_user: User = Depends(get_current_user)
):
    if payload.email:
        # Check if email is already taken
        existing_email = db.query(User).filter(User.email == payload.email).first()
        if existing_email and existing_email.id != current_user.id:
            raise HTTPException(status_code=400, detail="Email already in use.")
        current_user.email = payload.email
        
    if payload.password:
        current_user.password_hash = get_password_hash(payload.password)
        
    db.commit()
    db.refresh(current_user)
    
    # Log activity
    audit = ActivityLog(
        user_id=current_user.id,
        action="Updated Profile",
        details="User modified account credentials/email."
    )
    db.add(audit)
    db.commit()
    
    return current_user

@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: int, 
    db: Session = Depends(get_db), 
    current_user: User = Depends(require_superadmin)
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
        
    if user.id == current_user.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own administrative session.")
        
    db.delete(user)
    
    # Log activity
    audit = ActivityLog(
        user_id=current_user.id,
        action="Deleted User Account",
        details=f"Admin deleted user ID: {user_id}."
    )
    db.add(audit)
    db.commit()
    
    return Response(status_code=status.HTTP_204_NO_CONTENT)
