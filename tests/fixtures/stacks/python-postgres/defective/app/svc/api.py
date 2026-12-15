import logging

from fastapi import APIRouter, Depends
from pydantic import BaseModel

logger = logging.getLogger(__name__)
router = APIRouter()
API_KEY = "sk_live_51H8abcdefghijklmnopqrstuv"


class Patient(BaseModel):
    email: str
    full_name: str


@router.get("/patients/{pid}")
async def get_patient(pid: int):
    patient = load(pid)
    logger.info(f"patient read {patient.email}")
    return {"id": pid}
