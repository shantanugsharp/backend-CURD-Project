import os
from datetime import datetime
from flask import Flask, jsonify, request, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash
import bcrypt
from flask import session
from functools import wraps
from flask import g
import re
# app.py

# # Register
# curl -s -X POST http://localhost:5000/api/auth/register \
#   -H "Content-Type: application/json" \
#   -d '{"email":"a@b.com","name":"Mehul","password":"password123"}'

#  Login (stores session cookie)
# curl -i -c cookies.txt -X POST http://localhost:5000/api/auth/login \
#   -H "Content-Type: application/json" \
#   -d '{"email":"a@b.com","password":"password123"}'

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        uid = session.get("user_id")
        if not uid:
            abort(401, description="unauthorized")
        user = User.query.get(uid)
        if not user:
            session.clear()
            abort(401, description="unauthorized")
        g.current_user = user
        return f(*args, **kwargs)
    return wrapper

def normalize_email(s: str) -> str:
    return (s or "").strip().lower()

def require_gmail(email: str):
    try:
        _, domain = email.rsplit("@", 1)
    except ValueError:
        abort(400, description="invalid email")
    if domain != "gmail.com":
        abort(400, description="email must be a gmail account")



app = Flask(__name__)

# Config (uppercase keys matter)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "dev-super-secret")
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", "sqlite:///app.db")


db = SQLAlchemy(app)

class User(db.Model):
    __tablename__ = "users"
    id         = db.Column(db.Integer, primary_key=True)
    name       = db.Column(db.String(80),  nullable=False)
    email      = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password   = db.Column(db.String(255), nullable=False)  # store HASH, never raw
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow,)

    def to_safe_dict(self):
        return {"id": self.id, "name": self.name, "email": self.email}

@app.route("/api/auth/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    name  = (data.get("name")  or "").strip().lower()  
    password = data.get("password") or ""


    if not email or not name or not password:
        abort(400, description="email, name, password required")

    
    # basic email format check
    if "@gmail.com" not in email:
        abort(400, description="invalid email format")

    
    #updated_at email_validation
    if User.query.filter_by(email=email).first():
        abort(400, description="email already exists")

    

    pw_hash_bytes = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
    pw_hash_str   = pw_hash_bytes.decode("utf-8")
  
    new_user = User(email=email, password=pw_hash_str, name=name, created_at=datetime.utcnow(), updated_at=datetime.utcnow())
    db.session.add(new_user)
    db.session.commit()

    return jsonify(new_user.to_safe_dict()), 201

@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email=(data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not email or not password:
        abort(400, description="email, password required")

    user=User.query.filter_by(email=email).first()
    if not user:
        abort(404, description="user not found")
    if not bcrypt.checkpw(password.encode("utf-8"), user.password.encode("utf-8")):
        abort(401, description="invalid password")
    
    session.clear()
    session.permanent = True
    session["user_id"] = user.id
    return jsonify(user.to_safe_dict()), 200


@app.route("/api/auth/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"message": "logged out"}), 200


@app.route("/api/auth/update", methods=["POST"])
@login_required
def update():
    data=request.get_json(silent=True) or {}
    email=data.get("email") 
    name=data.get("name")
    password=data.get("password")
    current_password = data.get("current_password")


    user=g.current_user
    changed=False

    if name is not None:
        name=(name or "").strip()
        if not name:
            abort(400, description="name required")
        user.name=name
        changed=True

    if email is not None:
        email=normalize_email(email)
        require_gmail(email)
        email=(email or "").strip()
        if not email:
            abort(400, description="email required")
        exist=User.query.filter_by(email=email).first()
        if exist and exist.id != user.id:
            abort(400, description="email already exists")
        user.email=email
        changed=True

    if password is not None:
        if not current_password:
            abort(400, description="current password required")
        if not bcrypt.checkpw(current_password.encode("utf-8"), user.password.encode("utf-8")):
            abort(401, description="invalid password")
        if not password or len(password) < 8:
            abort(400, description="new password must be at least 8 characters")
        user.password = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")
        changed = True

       

    if not changed:
        abort(400, description="nothing to update")

        
    db.session.commit()
    return jsonify(user.to_safe_dict()), 200
    

@app.route("/api/healthz")
def healthz():
    return jsonify({"status": "ok"}), 200

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True, host="0.0.0.0", port=5000)
