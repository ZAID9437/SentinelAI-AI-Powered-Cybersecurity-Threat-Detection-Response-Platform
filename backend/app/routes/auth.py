from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from datetime import timedelta
from typing import Optional
from ..database import get_db
from ..models import User, Role, LoginHistory, ActivityLog
from ..schemas import UserRegister, UserLogin, Token, UserProfileOut
from ..core.security import verify_password, get_password_hash, create_access_token, get_current_user

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

@router.post("/register", response_model=UserProfileOut, status_code=status.HTTP_201_CREATED)
def register(user_in: UserRegister, db: Session = Depends(get_db)):
    # Check if username or email already exists
    if db.query(User).filter(User.username == user_in.username).first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered."
        )
    if db.query(User).filter(User.email == user_in.email).first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered."
        )
        
    # Standard role for new registers is "User" (ID: 3)
    user_role = db.query(Role).filter(Role.name == "User").first()
    role_id = user_role.id if user_role else 3
    
    new_user = User(
        username=user_in.username,
        email=user_in.email,
        password_hash=get_password_hash(user_in.password),
        role_id=role_id
    )
    
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    
    # Log activity
    log = ActivityLog(
        user_id=new_user.id,
        action="User Registered",
        details=f"Account created with username: {new_user.username}"
    )
    db.add(log)
    db.commit()
    
    return new_user

@router.post("/login", response_model=Token)
def login(request: Request, user_in: Optional[UserLogin] = None, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    # Handles both normal JSON payload and OAuth2PasswordRequestForm
    username = form_data.username if form_data.username else (user_in.username if user_in else None)
    password = form_data.password if form_data.password else (user_in.password if user_in else None)
    
    if not username or not password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username and password are required."
        )
        
    user = db.query(User).filter(User.username == username).first()
    
    ip_addr = request.client.host if request.client else "127.0.0.1"
    user_agent = request.headers.get("user-agent", "Unknown")
    
    if not user or not verify_password(password, user.password_hash):
        if user:
            # Log failed attempt
            login_record = LoginHistory(
                user_id=user.id,
                ip_address=ip_addr,
                browser=user_agent,
                login_status=False
            )
            db.add(login_record)
            db.commit()
            
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
        
    # Log successful attempt
    login_record = LoginHistory(
        user_id=user.id,
        ip_address=ip_addr,
        browser=user_agent,
        login_status=True
    )
    db.add(login_record)
    
    # Log activity
    log = ActivityLog(
        user_id=user.id,
        action="User Logged In",
        ip_address=ip_addr,
        details=f"Login session started from browser: {user_agent[:100]}"
    )
    db.add(log)
    db.commit()
    
    # Generate token
    user_role = db.query(Role).filter(Role.id == user.role_id).first()
    role_name = user_role.name if user_role else "User"
    
    access_token = create_access_token(
        data={"sub": user.username, "role": role_name}
    )
    
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "role": role_name,
        "username": user.username
    }

@router.get("/me", response_model=UserProfileOut)
def read_current_user(current_user: User = Depends(get_current_user)):
    return current_user
