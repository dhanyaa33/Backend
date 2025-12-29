# ==========================================
# SUREPATH BACKEND — FINAL UNIFIED VERSION
# ==========================================

from fastapi import FastAPI, UploadFile, File, Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, EmailStr
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from ortools.linear_solver import pywraplp
from passlib.context import CryptContext
from jose import jwt, JWTError
from datetime import datetime, timedelta
import google.generativeai as genai
import json, re, random

from io import BytesIO
from pypdf import PdfReader

# ==========================================
# APP & DATABASE
# ==========================================

app = FastAPI(title="SurePath Backend")

DATABASE_URL = "sqlite:///./surepath.db"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")


# ==========================================
# JWT CONFIG (STUDENTS)
# ==========================================

SECRET_KEY = "SUREPATH_SECRET_KEY"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/student/login")

# ==========================================
# DATABASE MODELS
# ==========================================

class Student(Base):
    __tablename__ = "students"

    id = Column(Integer, primary_key=True)
    name = Column(String)
    email = Column(String, unique=True)
    password_hash = Column(String)

    skills = Column(String)
    district_type = Column(String)
    category = Column(String)
    location = Column(String)

    otp = Column(String, nullable=True)
    otp_expiry = Column(String, nullable=True)


class Internship(Base):
    __tablename__ = "internships"

    id = Column(Integer, primary_key=True)
    role = Column(String)
    skill_needed = Column(String)
    location = Column(String)
    capacity = Column(Integer)


class Allocation(Base):
    __tablename__ = "allocations"

    id = Column(Integer, primary_key=True)
    student_id = Column(Integer)
    internship_id = Column(Integer)
    score = Column(Integer)
    reason = Column(String)


class Admin(Base):
    __tablename__ = "admins"

    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True)
    password_hash = Column(String)
    otp = Column(String, nullable=True)
    otp_expiry = Column(String, nullable=True)


Base.metadata.create_all(bind=engine)

# ==========================================
# DEFAULT ADMIN
# ==========================================

def create_default_admin():
    db = SessionLocal()
    if not db.query(Admin).first():
        db.add(Admin(
            email="admin@surepath.com",
            password_hash=pwd_context.hash("admin123")
        ))
        db.commit()
    db.close()

create_default_admin()

# ==========================================
# GEMINI CONFIG
# ==========================================

genai.configure(api_key="AIzaSyAovseX002v3bOWlpRa2Nudm1LC2WMMFCo")
model = genai.GenerativeModel("gemini-pro")


# ==========================================
# SCHEMAS
# ==========================================

class StudentRegister(BaseModel):
    name: str
    email: EmailStr
    password: str
    skills: list[str]
    district_type: str
    category: str
    location: str


class StudentLogin(BaseModel):
    email: EmailStr
    password: str


class InternshipInput(BaseModel):
    role: str
    skill_needed: str
    location: str
    capacity: int


class ForgotPassword(BaseModel):
    email: EmailStr


class ResetPassword(BaseModel):
    email: EmailStr
    otp: str
    new_password: str

# ==========================================
# UTILITIES
# ==========================================

def extract_json(text: str):
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        raise ValueError("No JSON found")
    return json.loads(match.group())


def create_access_token(email: str):
    payload = {
        "sub": email,
        "exp": datetime.now() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def get_current_student(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email = payload.get("sub")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

    student = db.query(Student).filter_by(email=email).first()
    if not student:
        raise HTTPException(status_code=401, detail="Student not found")
    return student

# ==========================================
# HEALTH CHECK
# ==========================================

@app.get("/")
def home():
    return {"status": "SurePath backend running"}

# ==========================================
# STUDENT AUTH (JWT)
# ==========================================

@app.post("/student/register")
def student_register(data: StudentRegister, db: Session = Depends(get_db)):
    if db.query(Student).filter_by(email=data.email).first():
        raise HTTPException(status_code=400, detail="Email already exists")

    student = Student(
        name=data.name.strip(),
        email=data.email,
        password_hash=pwd_context.hash(data.password),
        skills=",".join(s.lower().strip() for s in data.skills if s.strip()),
        district_type=data.district_type.strip(),
        category=data.category.strip(),
        location=data.location.lower().strip()
    )
    db.add(student)
    db.commit()
    return {"message": "Student registered"}


@app.post("/student/login")
def student_login(data: StudentLogin, db: Session = Depends(get_db)):
    student = db.query(Student).filter_by(email=data.email).first()
    if not student or not pwd_context.verify(data.password, student.password_hash):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = create_access_token(student.email)
    return {"access_token": token, "token_type": "bearer"}


@app.get("/student/me")
def student_profile(student: Student = Depends(get_current_student)):
    return {
        "name": student.name,
        "email": student.email,
        "location": student.location,
        "district_type": student.district_type
    }

# ==========================================
# STUDENT FORGOT PASSWORD (OTP)
# ==========================================

@app.post("/student/forgot-password")
def student_forgot(data: ForgotPassword, db: Session = Depends(get_db)):
    student = db.query(Student).filter_by(email=data.email).first()
    if not student:
        raise HTTPException(status_code=404, detail="Student not found")

    otp = str(random.randint(100000, 999999))
    student.otp = otp
    student.otp_expiry = (datetime.now() + timedelta(minutes=5)).isoformat()
    db.commit()

    return {"message": "OTP sent (demo)", "otp_for_demo": otp}


@app.post("/student/reset-password")
def student_reset(data: ResetPassword, db: Session = Depends(get_db)):
    student = db.query(Student).filter_by(email=data.email).first()
    if not student or student.otp != data.otp:
        raise HTTPException(status_code=400, detail="Invalid OTP")

    if datetime.fromisoformat(student.otp_expiry) < datetime.now():
        raise HTTPException(status_code=400, detail="OTP expired")

    student.password_hash = pwd_context.hash(data.new_password)
    student.otp = None
    student.otp_expiry = None
    db.commit()

    return {"message": "Password reset successful"}

# ==========================================
# ADMIN FORGOT PASSWORD (OTP)
# ==========================================

@app.post("/admin/forgot-password")
def admin_forgot(data: ForgotPassword, db: Session = Depends(get_db)):
    admin = db.query(Admin).filter_by(email=data.email).first()
    if not admin:
        raise HTTPException(status_code=404, detail="Admin not found")

    otp = str(random.randint(100000, 999999))
    admin.otp = otp
    admin.otp_expiry = (datetime.now() + timedelta(minutes=5)).isoformat()
    db.commit()

    return {"message": "OTP sent (demo)", "otp_for_demo": otp}


@app.post("/admin/reset-password")
def admin_reset(data: ResetPassword, db: Session = Depends(get_db)):
    admin = db.query(Admin).filter_by(email=data.email).first()
    if not admin or admin.otp != data.otp:
        raise HTTPException(status_code=400, detail="Invalid OTP")

    if datetime.fromisoformat(admin.otp_expiry) < datetime.now():
        raise HTTPException(status_code=400, detail="OTP expired")

    admin.password_hash = pwd_context.hash(data.new_password)
    admin.otp = None
    admin.otp_expiry = None
    db.commit()

    return {"message": "Password reset successful"}

# ==========================================
# ADMIN — ADD INTERNSHIP
# ==========================================

@app.post("/admin/add-internship")
def add_internship(job: InternshipInput, db: Session = Depends(get_db)):
    internship = Internship(
        role=job.role.strip(),
        skill_needed=job.skill_needed.lower().strip(),
        location=job.location.lower().strip(),
        capacity=job.capacity
    )
    db.add(internship)
    db.commit()
    return {"message": "Internship added"}

# ==========================================
# RESUME PARSING (AI)
# ==========================================


@app.post("/parse-resume")
async def parse_resume(file: UploadFile = File(...)):
    content = await file.read()

    # Extract text
    if file.content_type == "application/pdf":
        reader = PdfReader(BytesIO(content))
        text = "".join(page.extract_text() or "" for page in reader.pages)
    else:
        text = content.decode("utf-8", errors="ignore")

    if not text.strip():
        raise HTTPException(status_code=400, detail="Resume has no readable text")

    prompt = f"""
    Return ONLY JSON with:
    name, skills (array), district_type, category, location
    Resume:
    {text}
    """

    # 🔹 TRY GEMINI (may fail)
    try:
        response = model.generate_content(prompt)
        return extract_json(response.text)
    except Exception:
        # ✅ FALLBACK (NO CRASH)
        return fallback_resume_parser(text)

def fallback_resume_parser(text: str):
    """
    Simple rule-based parser (demo-safe fallback)
    """
    def find(label):
        for line in text.splitlines():
            if label.lower() in line.lower():
                return line.split(":", 1)[-1].strip()
        return ""

    skills_raw = find("skills")
    skills = [s.strip().lower() for s in skills_raw.split(",") if s.strip()]

    return {
        "name": find("name") or "Unknown",
        "skills": skills,
        "district_type": find("district") or "Urban",
        "category": find("category") or "General",
        "location": find("location") or "Unknown"
    }


# ==========================================
# ALLOCATION ENGINE
# ==========================================

@app.post("/run-allocation")
def run_allocation(db: Session = Depends(get_db)):
    students = db.query(Student).all()
    internships = db.query(Internship).all()

    solver = pywraplp.Solver.CreateSolver("SCIP")
    x, objective = {}, solver.Objective()

    for i, s in enumerate(students):
        skills = set(s.skills.split(",")) if s.skills else set()

        for j, job in enumerate(internships):
            score = 0
            if job.skill_needed in skills:
                score += 10
            if s.district_type in ["Rural", "Aspirational"]:
                score += 10
            if s.location == job.location:
                score += 5

            x[i, j] = solver.IntVar(0, 1, "")
            objective.SetCoefficient(x[i, j], score)

    objective.SetMaximization()

    for i in range(len(students)):
        solver.Add(sum(x[i, j] for j in range(len(internships))) <= 1)

    for j, job in enumerate(internships):
        solver.Add(sum(x[i, j] for i in range(len(students))) <= job.capacity)

    solver.Solve()
    db.query(Allocation).delete()

    results = []
    for i, s in enumerate(students):
        for j, job in enumerate(internships):
            if x[i, j].solution_value() > 0.5:
                db.add(Allocation(
                    student_id=s.id,
                    internship_id=job.id,
                    score=int(objective.GetCoefficient(x[i, j])),
                    reason="Skill + Equity Optimized"
                ))
                results.append({"student": s.name, "internship": job.role})

    db.commit()
    return results
