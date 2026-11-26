"""Read-only UI metadata. Never return profile credentials or arbitrary files."""
import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import get_current_user
from app.config import settings
from app.schemas.target_profile import TargetProfile

router = APIRouter(prefix="/api/workspace", tags=["workspace"], dependencies=[Depends(get_current_user)])
EVIDENCE = Path(__file__).resolve().parents[2] / "validation"


@router.get("/target-profiles")
def target_profiles():
    if not settings.TARGET_PROFILES_FILE:
        return []
    try:
        raw = json.loads(Path(settings.TARGET_PROFILES_FILE).read_text(encoding="utf-8"))
        profiles = [(name, TargetProfile.model_validate(value)) for name, value in raw.items()]
    except (OSError, ValueError, TypeError, AttributeError):
        raise HTTPException(503, "Target profiles are unavailable. Ask your lab operator to check the configuration.") from None
    return [{"name": name, "origin": p.origin, "access_checks": len(p.access_checks)} for name, p in profiles]


@router.get("/evaluation")
def evaluation():
    # Only curated aggregate evidence is published; scan data stays in owned APIs.
    result = {}
    for name, filename in {"evaluation": "o5/frozen-evaluation.json", "zap": "zap/comparison.json",
                           "recovery": "recovery/trials.json", "severity": "o3/severity.json"}.items():
        path = EVIDENCE / filename
        try:
            result[name] = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
        except (OSError, ValueError):
            raise HTTPException(503, "Saved evaluation evidence could not be read.") from None
    return result
