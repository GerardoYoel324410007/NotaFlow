import os
import json
import time
import uuid
from datetime import datetime, timedelta, timezone
import bcrypt
import boto3
import jwt
import psycopg2
from dotenv import load_dotenv
from fastapi import FastAPI, Depends, HTTPException, Request, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

load_dotenv()

app = FastAPI(title=os.getenv("APP_NAME", "NotaFlow API"), version="0.4.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

JWT_SECRET = os.getenv("JWT_SECRET", "dev-secret-key")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")
_summary_cache = {}

def get_db_connection():
    return psycopg2.connect(os.getenv("DATABASE_URL"))

def get_s3_client():
    return boto3.client(
        "s3",
        endpoint_url=os.getenv("S3_ENDPOINT"),
        region_name=os.getenv("S3_REGION", "ap-northeast-2"),
        aws_access_key_id=os.getenv("S3_ACCESS_KEY_ID"),
        aws_secret_access_key=os.getenv("S3_SECRET_ACCESS_KEY"),
    )

def log_json(level: str, endpoint: str, message: str):
    print(json.dumps({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "level": level,
        "endpoint": endpoint,
        "message": message
    }))

class RegisterInput(BaseModel):
    store_id: int = 1
    username: str
    password: str
    role: str = "Owner"

class InvoiceInput(BaseModel):
    product_id: int
    qty: int

def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Token tidak valid atau kedaluwarsa")

def require_owner(user: dict = Depends(get_current_user)):
    if user.get("role") != "Owner":
        raise HTTPException(status_code=403, detail="Akses ditolak: Khusus Owner")
    return user
@app.get("/")
def root():
    return {"message": "NotaFlow API aktif", "docs": "/docs", "health": "/health"}

@app.get("/health")
def health_check():
    conn = get_db_connection()
    with conn.cursor() as cur:
        cur.execute("SELECT 1;")
    conn.close()
    return {"status": "ok", "database": "connected"}

@app.post("/auth/register", status_code=201)
def register(data: RegisterInput):
    if data.role not in ["Owner", "Staff"]:
        raise HTTPException(status_code=400, detail="Role harus Owner atau Staff")
    hashed = bcrypt.hashpw(data.password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO users (store_id, username, password_hash, role) VALUES (%s, %s, %s, %s) RETURNING id;",
                (data.store_id, data.username, hashed, data.role)
            )
            user_id = cur.fetchone()[0]
        conn.commit()
        return {"id": user_id, "username": data.username, "role": data.role}
    except psycopg2.errors.UniqueViolation:
        conn.rollback()
        raise HTTPException(status_code=400, detail="Username sudah dipakai")
    finally:
        conn.close()

@app.post("/auth/login")
@limiter.limit("5/minute")
def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, store_id, password_hash, role FROM users WHERE username = %s;",
                (form_data.username,)
            )
            row = cur.fetchone()
    finally:
        conn.close()

    if not row or not bcrypt.checkpw(form_data.password.encode("utf-8"), row[2].encode("utf-8")):
        raise HTTPException(status_code=401, detail="Username atau password salah")

    token_data = {
        "sub": form_data.username,
        "user_id": row[0],
        "store_id": row[1],
        "role": row[3],
        "exp": datetime.now(timezone.utc) + timedelta(hours=2)
    }
    token = jwt.encode(token_data, JWT_SECRET, algorithm="HS256")
    return {"access_token": token, "token_type": "bearer", "role": row[3]}

@app.get("/products")
def list_products(user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id, name, price, stock FROM products WHERE store_id = %s ORDER BY id;",
                (user["store_id"],)
            )
            rows = cur.fetchall()
        return [{"id": r[0], "name": r[1], "price": float(r[2]), "stock": r[3]} for r in rows]
    finally:
        conn.close()

@app.post("/invoices", status_code=201)
def create_invoice(data: InvoiceInput, user: dict = Depends(get_current_user)):
    if data.qty <= 0:
        raise HTTPException(status_code=400, detail="Jumlah beli harus lebih dari 0")
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SET LOCAL app.current_store_id = %s;", (user["store_id"],))
            cur.execute(
                "UPDATE products SET stock = stock - %s WHERE id = %s AND store_id = %s RETURNING price;",
                (data.qty, data.product_id, user["store_id"])
            )
            prod = cur.fetchone()
            if not prod:
                raise HTTPException(status_code=404, detail="Produk tidak ditemukan")
            total = prod[0] * data.qty
            cur.execute(
                "INSERT INTO invoices (store_id, total) VALUES (%s, %s) RETURNING id;",
                (user["store_id"], total)
            )
            invoice_id = cur.fetchone()[0]
        conn.commit()
        _summary_cache.pop(user["store_id"], None)
        log_json("INFO", "/invoices", f"Invoice #{invoice_id} created")
        return {"invoice_id": invoice_id, "total": float(total)}
    except psycopg2.errors.CheckViolation:
        conn.rollback()
        raise HTTPException(status_code=400, detail="Stok produk tidak mencukupi")
    except HTTPException:
        conn.rollback()
        raise
    finally:
        conn.close()

@app.get("/invoices")
def list_invoices(user: dict = Depends(get_current_user)):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SET LOCAL app.current_store_id = %s;", (user["store_id"],))
            cur.execute(
                "SELECT id, total, proof_url, created_at FROM invoices WHERE store_id = %s ORDER BY id DESC;",
                (user["store_id"],)
            )
            rows = cur.fetchall()
        conn.commit()
        return [
            {"id": r[0], "total": float(r[1]), "proof_url": r[2], "created_at": r[3].isoformat()}
            for r in rows
        ]
    finally:
        conn.close()

@app.post("/invoices/{invoice_id}/proof")
async def upload_proof(
    invoice_id: int,
    file: UploadFile = File(...),
    user: dict = Depends(get_current_user)
):
    allowed_types = {"image/jpeg": ".jpg", "image/png": ".png", "application/pdf": ".pdf"}
    if file.content_type not in allowed_types:
        raise HTTPException(status_code=400, detail="Format file harus JPG, PNG, atau PDF")

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SET LOCAL app.current_store_id = %s;", (user["store_id"],))
            cur.execute(
                "SELECT id FROM invoices WHERE id = %s AND store_id = %s;",
                (invoice_id, user["store_id"])
            )
            if not cur.fetchone():
                raise HTTPException(status_code=404, detail="Invoice tidak ditemukan")

            ext = allowed_types[file.content_type]
            file_key = f"store_{user['store_id']}/inv_{invoice_id}_{uuid.uuid4().hex}{ext}"

            s3 = get_s3_client()
            s3.upload_fileobj(
                file.file,
                os.getenv("S3_BUCKET", "invoice-proofs"),
                file_key,
                ExtraArgs={"ContentType": file.content_type}
            )

            public_base = os.getenv("S3_PUBLIC_URL_BASE", "").rstrip("/")
            proof_url = f"{public_base}/{file_key}"

            cur.execute(
                "UPDATE invoices SET proof_url = %s WHERE id = %s AND store_id = %s;",
                (proof_url, invoice_id, user["store_id"])
            )
        conn.commit()
        log_json("INFO", f"/invoices/{invoice_id}/proof", f"Uploaded {file_key}")
        return {"invoice_id": invoice_id, "proof_url": proof_url}
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        raise HTTPException(status_code=500, detail=f"Gagal upload ke storage: {str(e)}")
    finally:
        conn.close()

@app.delete("/invoices/{invoice_id}")
def delete_invoice(invoice_id: int, user: dict = Depends(require_owner)):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SET LOCAL app.current_store_id = %s;", (user["store_id"],))
            cur.execute(
                "DELETE FROM invoices WHERE id = %s AND store_id = %s RETURNING id;",
                (invoice_id, user["store_id"])
            )
            deleted = cur.fetchone()
        conn.commit()
        if not deleted:
            raise HTTPException(status_code=404, detail="Invoice tidak ditemukan")
        _summary_cache.pop(user["store_id"], None)
        return {"deleted_invoice_id": deleted[0]}
    finally:
        conn.close()

@app.get("/reports/summary")
def get_summary(user: dict = Depends(require_owner)):
    store_id = user["store_id"]
    now = time.time()
    cached = _summary_cache.get(store_id)
    if cached and now < cached["expires_at"]:
        return {**cached["data"], "source": "cache"}

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SET LOCAL app.current_store_id = %s;", (store_id,))
            cur.execute(
                "SELECT COUNT(*), COALESCE(SUM(total), 0) FROM invoices WHERE store_id = %s;",
                (store_id,)
            )
            count, total = cur.fetchone()
        conn.commit()
        data = {"total_transaksi": count, "total_omzet": float(total)}
        _summary_cache[store_id] = {"data": data, "expires_at": now + 300}
        return {**data, "source": "database"}
    finally:
        conn.close()
