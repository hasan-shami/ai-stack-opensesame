"""
OpenSesame AI - Custom Auth Backend
Handles user registration with extended profile fields
"""

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, EmailStr, field_validator
import httpx
import psycopg2
from psycopg2.extras import RealDictCursor
from typing import Optional
import os
import re
from datetime import datetime

app = FastAPI(title="OpenSesame Auth API", version="1.0.0")

# =============================================================================
# Configuration
# =============================================================================

AUTH0_DOMAIN = os.getenv("AUTH0_DOMAIN", "")
AUTH0_CLIENT_ID = os.getenv("AUTH0_CLIENT_ID", "")
AUTH0_CLIENT_SECRET = os.getenv("AUTH0_CLIENT_SECRET", "")
DATABASE_URL = os.getenv("DATABASE_URL", "")
ALLOWED_ORIGINS = os.getenv("ALLOWED_ORIGINS", "https://www.opensesameai.online,https://opensesameai.online").split(",")

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# =============================================================================
# Models
# =============================================================================

class SignupRequest(BaseModel):
    email: EmailStr
    password: str
    first_name: str
    last_name: str
    phone_number: Optional[str] = None
    country: str

    @field_validator('password')
    @classmethod
    def validate_password(cls, v):
        if len(v) < 8:
            raise ValueError('Password must be at least 8 characters')
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one number')
        return v

    @field_validator('first_name', 'last_name')
    @classmethod
    def validate_name(cls, v):
        if len(v.strip()) < 2:
            raise ValueError('Name must be at least 2 characters')
        return v.strip()

#    @field_validator('phone_number')
#    @classmethod
#    def validate_phone(cls, v):
#        # Remove spaces and dashes for validation
#        cleaned = re.sub(r'[\s\-\(\)]', '', v)
#        if not re.match(r'^\+?[\d]{8,15}$', cleaned):
#            raise ValueError('Invalid phone number format')
#        return v.strip()

class SignupResponse(BaseModel):
    success: bool
    message: str
    user_id: str = None

class UserProfile(BaseModel):
    email: str
    first_name: str
    last_name: str
    phone_number: str
    country: str
    created_at: datetime

# =============================================================================
# Database
# =============================================================================

def get_db_connection():
    """Get database connection"""
    return psycopg2.connect(DATABASE_URL)

def init_db():
    """Initialize database table"""
    conn = get_db_connection()
    cur = conn.cursor()
    try:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS user_profiles (
                id SERIAL PRIMARY KEY,
                auth0_user_id VARCHAR(255) UNIQUE,
                email VARCHAR(255) UNIQUE NOT NULL,
                first_name VARCHAR(100) NOT NULL,
                last_name VARCHAR(100) NOT NULL,
                phone_number VARCHAR(50),
                country VARCHAR(100),
                created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
            );
            
            CREATE INDEX IF NOT EXISTS idx_user_profiles_email ON user_profiles(email);
            CREATE INDEX IF NOT EXISTS idx_user_profiles_auth0_id ON user_profiles(auth0_user_id);
        """)
        conn.commit()
        print("Database initialized successfully")
    except Exception as e:
        print(f"Database init error: {e}")
        conn.rollback()
    finally:
        cur.close()
        conn.close()

# =============================================================================
# Auth0 Integration
# =============================================================================

async def get_auth0_management_token() -> str:
    """Get Auth0 Management API token"""
    async with httpx.AsyncClient() as client:
        response = await client.post(
            f"https://{AUTH0_DOMAIN}/oauth/token",
            json={
                "grant_type": "client_credentials",
                "client_id": AUTH0_CLIENT_ID,
                "client_secret": AUTH0_CLIENT_SECRET,
                "audience": f"https://{AUTH0_DOMAIN}/api/v2/"
            },
            timeout=30.0
        )
        
        if response.status_code != 200:
            print(f"Auth0 token error: {response.text}")
            raise HTTPException(
                status_code=500, 
                detail="Failed to connect to authentication service"
            )
        
        return response.json()["access_token"]

async def create_auth0_user(
    email: str, 
    password: str, 
    first_name: str, 
    last_name: str,
    phone_number: str,
    country: str
) -> dict:
    """Create user in Auth0"""
    mgmt_token = await get_auth0_management_token()
    
    async with httpx.AsyncClient() as client:
        response = await client.post(
            f"https://{AUTH0_DOMAIN}/api/v2/users",
            headers={
                "Authorization": f"Bearer {mgmt_token}",
                "Content-Type": "application/json"
            },
            json={
                "email": email,
                "password": password,
                "connection": "Username-Password-Authentication",
                "email_verified": False,
                "given_name": first_name,
                "family_name": last_name,
                "name": f"{first_name} {last_name}",
                "user_metadata": {
                    "phone_number": phone_number,
                    "country": country
                }
            },
            timeout=30.0
        )
        
        if response.status_code == 409:
            raise HTTPException(
                status_code=400, 
                detail="An account with this email already exists"
            )
        
        if response.status_code == 400:
            error_data = response.json()
            error_msg = error_data.get("message", "Invalid request")
            # Check for password policy errors
            if "PasswordStrengthError" in str(error_data):
                error_msg = "Password does not meet security requirements"
            raise HTTPException(status_code=400, detail=error_msg)
        
        if response.status_code != 201:
            print(f"Auth0 create user error: {response.text}")
            raise HTTPException(
                status_code=500, 
                detail="Failed to create account. Please try again."
            )
        
        return response.json()

# =============================================================================
# API Endpoints
# =============================================================================

@app.on_event("startup")
async def startup_event():
    """Initialize on startup"""
    if DATABASE_URL:
        init_db()
    else:
        print("WARNING: DATABASE_URL not set")

@app.get("/health")
async def health():
    """Health check endpoint"""
    return {"status": "healthy", "timestamp": datetime.utcnow().isoformat()}

@app.post("/api/signup", response_model=SignupResponse)
async def signup(request: SignupRequest):
    """
    Create a new user account
    
    1. Validates input
    2. Creates user in Auth0
    3. Stores extended profile in Postgres
    """
    try:
        # 1. Create user in Auth0
        auth0_user = await create_auth0_user(
            email=request.email,
            password=request.password,
            first_name=request.first_name,
            last_name=request.last_name,
            phone_number=request.phone_number,
            country=request.country
        )
        
        auth0_user_id = auth0_user["user_id"]
        
        # 2. Store profile in Postgres
        conn = get_db_connection()
        cur = conn.cursor()
        try:
            cur.execute("""
                INSERT INTO user_profiles 
                    (auth0_user_id, email, first_name, last_name, phone_number, country)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (email) DO UPDATE SET
                    auth0_user_id = EXCLUDED.auth0_user_id,
                    first_name = EXCLUDED.first_name,
                    last_name = EXCLUDED.last_name,
                    phone_number = EXCLUDED.phone_number,
                    country = EXCLUDED.country,
                    updated_at = CURRENT_TIMESTAMP
                RETURNING id
            """, (
                auth0_user_id,
                request.email,
                request.first_name,
                request.last_name,
                request.phone_number,
                request.country
            ))
            conn.commit()
        except Exception as db_error:
            print(f"Database error: {db_error}")
            conn.rollback()
            # User was created in Auth0, so don't fail completely
        finally:
            cur.close()
            conn.close()
        
        return SignupResponse(
            success=True,
            message="Account created successfully! Please sign in.",
            user_id=auth0_user_id
        )
        
    except HTTPException:
        raise
    except ValueError as ve:
        raise HTTPException(status_code=400, detail=str(ve))
    except Exception as e:
        print(f"Signup error: {e}")
        raise HTTPException(
            status_code=500, 
            detail="An unexpected error occurred. Please try again."
        )

@app.get("/api/user/{email}", response_model=UserProfile)
async def get_user_profile(email: str):
    """Get user profile by email (for internal use)"""
    conn = get_db_connection()
    cur = conn.cursor(cursor_factory=RealDictCursor)
    try:
        cur.execute("""
            SELECT email, first_name, last_name, phone_number, country, created_at
            FROM user_profiles
            WHERE email = %s
        """, (email,))
        
        result = cur.fetchone()
        if not result:
            raise HTTPException(status_code=404, detail="User not found")
        
        return UserProfile(**result)
    finally:
        cur.close()
        conn.close()

# =============================================================================
# Static Files & Pages
# =============================================================================

# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")

@app.get("/signup")
async def signup_page():
    """Serve signup page"""
    return FileResponse("static/signup.html")

@app.get("/login")
async def login_page():
    """Serve login page"""
    return FileResponse("static/login.html")

# =============================================================================
# Error Handlers
# =============================================================================

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail, "success": False}
    )

@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    print(f"Unhandled error: {exc}")
    return JSONResponse(
        status_code=500,
        content={"detail": "An unexpected error occurred", "success": False}
    )
