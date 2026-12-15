"""
[INPUT]: depends on the canonical forecast router in app.api.forecast
[OUTPUT]: exports router at the legacy ml_engine.api_router import path
[POS]: keeps legacy imports on the same forecast contract and request boundaries
[PROTOCOL]: Update this header on change, then check GEMINI.md
"""

from app.api.forecast import router as router
