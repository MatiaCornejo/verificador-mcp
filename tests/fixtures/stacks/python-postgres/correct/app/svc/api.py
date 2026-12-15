import logging

from fastapi import APIRouter, Depends
from pydantic import BaseModel

logger = logging.getLogger(__name__)
router = APIRouter()


class Patient(BaseModel):
    email: str
    full_name: str


@router.get("/patients/{pid}")
async def get_patient(pid: int, user=Depends(get_current_user)):
    logger.info("patient read", extra={"patient_id": pid})
    return {"id": pid}
