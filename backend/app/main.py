from fastapi import FastAPI

app = FastAPI(
    title="GPO2Intune AI",
    description="GPO to Intune migration assessment assistant",
    version="0.1.0",
)


@app.get("/health")
def health_check():
    """Simple endpoint to confirm the backend is running."""
    return {"status": "ok", "app": "GPO2Intune AI"}