from typing import List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models.entities import ApplicationSetting, User, UserRole
from app.schemas.dtos import SettingOut, SettingUpdate
from app.api.v1.deps import get_current_user, require_roles

router = APIRouter(prefix="/settings", tags=["Application Settings"])

@router.get("", response_model=List[SettingOut])
def get_settings(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    return db.query(ApplicationSetting).all()

@router.put("/{key}", response_model=SettingOut)
def update_setting(
    key: str,
    setting_in: SettingUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles([UserRole.ADMIN]))
):
    setting = db.query(ApplicationSetting).filter(ApplicationSetting.key == key).first()
    if not setting:
        setting = ApplicationSetting(key=key, value=setting_in.value)
        db.add(setting)
    else:
        setting.value = setting_in.value
    db.commit()
    db.refresh(setting)
    return setting
