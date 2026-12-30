from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.auth.router import router as auth_router
from app.db import pool


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        await pool.open(wait=True)
        yield
    finally:
        await pool.close()


app = FastAPI(title="RepoWatch", lifespan=lifespan)

app.include_router(auth_router)


@app.get("/health")
def health():
    return {"status": "ok"}
