import logging
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.core.security import verify_password, get_password_hash, create_access_token
from app.models.entities import User, UserRole
from app.schemas.dtos import UserRegisterRequest, UserLogin, UserOut, Token
from app.api.v1.deps import get_current_user

logger = logging.getLogger("netpulse.auth")

router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(user_in: UserRegisterRequest, db: Session = Depends(get_db)):
    # 1. Password confirmation check
    if user_in.confirm_password and user_in.password != user_in.confirm_password:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Passwords do not match."
        )

    # 2. Derive username if not explicitly provided
    full_name = (user_in.full_name or user_in.name or "").strip()
    username = (user_in.username or "").strip()
    clean_email = user_in.email.strip().lower()

    if not username:
        # Fallback to sanitized email prefix
        prefix = clean_email.split("@")[0].lower()
        clean_prefix = re.sub(r'[^a-zA-Z0-9_-]', '', prefix)
        username = clean_prefix if len(clean_prefix) >= 3 else f"user_{clean_prefix}"

    if len(username) < 3:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Username must be at least 3 characters long."
        )

    # 3. Prevent duplicate email registration (HTTP 409 Conflict)
    if db.query(User).filter(User.email.ilike(clean_email)).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered. Please sign in or use another email."
        )

    # 4. Prevent duplicate username registration (HTTP 409 Conflict)
    if db.query(User).filter(User.username.ilike(username)).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already registered. Please choose another username."
        )

    # 5. Role assignment security:
    # Public self-registration assigns VIEWER by default.
    # Security analyst role is permitted if requested, but ADMIN is strictly forbidden for public registration.
    assigned_role = UserRole.VIEWER
    if user_in.role == UserRole.ANALYST:
        assigned_role = UserRole.ANALYST

    # 6. Securely hash password with bcrypt
    hashed_pwd = get_password_hash(user_in.password)

    # 7. Create and persist user record
    try:
        new_user = User(
            username=username,
            email=clean_email,
            hashed_password=hashed_pwd,
            full_name=full_name or username,
            role=assigned_role,
            is_active=True
        )
        db.add(new_user)
        db.commit()
        db.refresh(new_user)
        logger.info(f"Registered new operator: {new_user.username} (role: {new_user.role})")
        return new_user
    except Exception as e:
        db.rollback()
        logger.error(f"Database error during user registration: {str(e)}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database error occurred while creating user profile."
        )

@router.post("/login", response_model=Token)
def login(login_data: UserLogin, db: Session = Depends(get_db)):
    identity = login_data.username.strip()
    user = db.query(User).filter(
        (User.username == identity) | (User.email.ilike(identity))
    ).first()

    if not user or not verify_password(login_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password."
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated."
        )

    user.last_login = datetime.now(timezone.utc)
    db.commit()

    role_str = user.role.value if hasattr(user.role, "value") else str(user.role)
    token = create_access_token(subject=user.username, role=role_str)
    return {
        "access_token": token,
        "token_type": "bearer",
        "role": role_str,
        "username": user.username
    }

@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)):
    return current_user
