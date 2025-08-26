from fastapi import FastAPI, Depends, HTTPException  
from sqlalchemy.orm import Session  
from fastapi.responses import JSONResponse  

from .database import SessionLocal  
from .models import User  
from .schemas import UserCreate, UserRead, Token  
from .security import get_password_hash, verify_password, create_access_token  
from sqlalchemy.exc import IntegrityError  

app = FastAPI(title="Auth API")  

# Dependency: get DB session  
def get_db():  
    db = SessionLocal()  
    try:  
        yield db  
    finally:  
        db.close()  

@app.post("/register", response_model=UserRead)  
def register(user: UserCreate, db: Session = Depends(get_db)):  
    hashed = get_password_hash(user.password)  
    db_user = User(username=user.username, email=user.email, password_hash=hashed)  
    db.add(db_user)  
    try:  
        db.commit()  
        db.refresh(db_user)  
    except IntegrityError:  
        db.rollback()  
        raise HTTPException(status_code=400, detail="Username atau email sudah terdaftar")  
    return db_user  

@app.post("/login")  
def login(form_data: UserCreate, db: Session = Depends(get_db)):  
    user = db.query(User).filter((User.username == form_data.username) | (User.email == form_data.email)).first()  
    if not user or not verify_password(form_data.password, user.password_hash):  
        raise HTTPException(status_code=401, detail="Username/Email atau password salah")  
    access_token = create_access_token({"sub": str(user.id)})  
    return {"access_token": access_token, "token_type": "bearer"}  

# run server pake :python -m uvicorn app.main:app --reload  