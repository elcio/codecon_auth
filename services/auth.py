import jwt
import time
import sqlite3
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from .. import config
from ..db import db

ph = PasswordHasher()


def new_user(email, password):
    password = ph.hash(password)
    try:
        user = db.user.validate_and_insert(email=email, password=password)
        db.commit()
        return user
    except sqlite3.IntegrityError:
        return {
            "id": None,
            "errors": {
                "email": "User already exists",
            }
        }


def token(user, exp=config.ACCESS_TOKEN_EXP):
    exp += int(time.time())
    return jwt.encode(
        {"id": user.id, "email": user.email, "exp": exp},
        config.JWT_SECRET,
        algorithm="HS256"
    )

def login(email, password):
    user = db(db.user.email == email).select().first()
    if not user:
        return False
    try:
        ph.verify(user.password, password)
    except VerifyMismatchError:
        return False
    refresh_token = token(user, config.REFRESH_TOKEN_EXP)
    r=db.refresh_token.insert(user=user, token=refresh_token)
    db.commit()
    return {
        "access_token": token(user),
        "refresh_token": refresh_token
    }


def refresh(refresh_token):
    db_token = db(db.refresh_token.token == refresh_token).select().first()
    if not db_token:
        return False
    try:
        jwt.decode(refresh_token, config.JWT_SECRET, algorithms=["HS256"])
    except:
        return False
    return token(db_token.user)


def logout(refresh_token):
    db(db.refresh_token.token == refresh_token).delete()
    db.commit()
    return True


def validate_token(token):
    try:
        data = jwt.decode(token, config.JWT_SECRET, algorithms=["HS256"])
    except:
        return False
    return data
