# =====================================================
# 1. Imports
# =====================================================
from flask import Flask, request, jsonify, render_template, redirect
from pymongo import MongoClient
from cryptography.fernet import Fernet
from functools import wraps
import bcrypt
import jwt
import datetime
import hashlib
import re


# =====================================================
# 2. Security Keys
# =====================================================
SECRET_KEY = "supersecretkey"
PEPPER = "mysupersecretpepper123"

AES_KEY = b"2mB4Z9wNm2l9Smz3z_3rj7SwD84cM3LNgFqF4QxPzC8="
cipher = Fernet(AES_KEY)


# =====================================================
# 3. Flask App Configuration
# =====================================================
app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY


# =====================================================
# 4. MongoDB Connection
# =====================================================
client = MongoClient("mongodb://localhost:27017/")
db = client["network_security_project"]
users_collection = db["UsersRoles"]

print("Connected successfully")


# =====================================================
# 5. Permissions Configuration
# =====================================================
permissions = {
    "admin": ["view_profile", "view_users", "delete_user"],
    "student": ["view_profile"]
}


# =====================================================
# 6. AES Encryption Functions
# =====================================================
def encrypt_data(data):
    return cipher.encrypt(data.encode()).decode()


def decrypt_data(encrypted_data):
    return cipher.decrypt(encrypted_data.encode()).decode()


# =====================================================
# 7. Validation Functions
# =====================================================
def is_valid_email(email):
    pattern = r"^[\w\.-]+@[\w\.-]+\.\w+$"
    return re.match(pattern, email) is not None


def is_valid_password(password):
    return len(password) >= 6


# =====================================================
# 8. JWT Functions
# =====================================================
def create_access_token(email, role):
    payload = {
        "email": email,
        "role": role,
        "type": "access",
        "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=5)
    }

    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def create_refresh_token(email):
    payload = {
        "email": email,
        "type": "refresh",
        "exp": datetime.datetime.utcnow() + datetime.timedelta(days=7)
    }

    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def hash_refresh_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


# =====================================================
# 9. JWT Authentication Decorator
# Protects routes using access token
# =====================================================
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):

        token = request.cookies.get("access_token")

        if not token:
            return jsonify({"message": "Access token is missing"}), 401

        try:
            data = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])

            if data["type"] != "access":
                return jsonify({"message": "Invalid token type"}), 401

            current_user = users_collection.find_one({
                "email": data["email"]
            })

            if not current_user:
                return jsonify({"message": "User not found"}), 404

        except:
            return jsonify({"message": "Token is invalid or expired"}), 401

        return f(current_user, *args, **kwargs)

    return decorated


# =====================================================
# 10. Signup Route
# Creates user, hashes password, encrypts email,
# and generates JWT tokens
# =====================================================
@app.route("/signup", methods=["POST"])
def signup():

    username = request.json["username"]
    email = request.json["email"]
    password = request.json["password"]
    role = request.json.get("role", "student")

    if not is_valid_email(email):
        return jsonify({"message": "Invalid email format"}), 400

    if not is_valid_password(password):
        return jsonify({"message": "Password must be at least 6 characters"}), 400

    if users_collection.find_one({"email": email}):
        return jsonify({"message": "User already exists"}), 400

    password_peppered = password + PEPPER
    hashed_password = bcrypt.hashpw(
        password_peppered.encode(),
        bcrypt.gensalt()
    )

    print("====================================")
    print("Original Password:", password)
    print("After Pepper:", password_peppered)
    print("Hashed Password:", hashed_password)
    print("====================================")

    user = {
        "username": username,
        "email": email,
        "encrypted_email": encrypt_data(email),
        "password": hashed_password,
        "role": role,
        "refresh_token_hash": None
    }

    users_collection.insert_one(user)

    access_token = create_access_token(email, role)
    refresh_token = create_refresh_token(email)

    users_collection.update_one(
        {"email": email},
        {"$set": {"refresh_token_hash": hash_refresh_token(refresh_token)}}
    )

    response = jsonify({
        "message": "User created",
        "username": username,
        "email": email,
        "role": role,
        "access_token": access_token,
        "refresh_token": refresh_token
    })

    response.set_cookie("access_token", access_token, httponly=True)
    response.set_cookie("refresh_token", refresh_token, httponly=True)

    return response


# =====================================================
# 11. Login Route
# Checks credentials and generates JWT tokens
# =====================================================
@app.route("/login", methods=["POST"])
def login():

    email = request.json["email"]
    password = request.json["password"]

    if not is_valid_email(email):
        return jsonify({"message": "Invalid email format"}), 400

    user = users_collection.find_one({"email": email})

    if user:
        password_peppered = password + PEPPER

        if bcrypt.checkpw(password_peppered.encode(), user["password"]):

            access_token = create_access_token(user["email"], user["role"])
            refresh_token = create_refresh_token(user["email"])

            users_collection.update_one(
                {"email": user["email"]},
                {"$set": {"refresh_token_hash": hash_refresh_token(refresh_token)}}
            )

            response = jsonify({
                "message": "Login successful",
                "username": user["username"],
                "email": user["email"],
                "role": user["role"],
                "access_token": access_token,
                "refresh_token": refresh_token
            })

            response.set_cookie("access_token", access_token, httponly=True)
            response.set_cookie("refresh_token", refresh_token, httponly=True)

            return response

    return jsonify({"message": "Invalid credentials"}), 401


# =====================================================
# 12. Refresh Token Route
# Uses refresh token to generate a new access token
# =====================================================
@app.route("/refresh", methods=["POST"])
def refresh():

    refresh_token = request.cookies.get("refresh_token")

    if not refresh_token:
        refresh_token = request.json.get("refresh_token")

    if not refresh_token:
        return jsonify({"message": "Refresh token is missing"}), 401

    try:
        data = jwt.decode(refresh_token, SECRET_KEY, algorithms=["HS256"])

        if data["type"] != "refresh":
            return jsonify({"message": "Invalid token type"}), 401

        user = users_collection.find_one({"email": data["email"]})

        if not user:
            return jsonify({"message": "User not found"}), 404

        stored_hash = user.get("refresh_token_hash")
        current_hash = hash_refresh_token(refresh_token)

        if stored_hash != current_hash:
            return jsonify({"message": "Refresh token revoked"}), 401

        new_access_token = create_access_token(
            user["email"],
            user["role"]
        )

        response = jsonify({
            "message": "Access token refreshed",
            "access_token": new_access_token
        })

        response.set_cookie("access_token", new_access_token, httponly=True)

        return response

    except:
        return jsonify({"message": "Invalid or expired refresh token"}), 401


# =====================================================
# 13. Profile Route
# Protected by JWT
# =====================================================
@app.route("/profile", methods=["GET"])
@token_required
def profile(current_user):

    return jsonify({
        "message": "Welcome",
        "username": current_user["username"],
        "email": current_user["email"],
        "role": current_user["role"]
    })


# =====================================================
# 14. Admin Route
# RBAC: Only admin can access
# =====================================================
@app.route("/admin", methods=["GET"])
@token_required
def admin(current_user):

    if current_user["role"] != "admin":
        return jsonify({"message": "Access denied"}), 403

    return jsonify({
        "message": "Welcome Admin",
        "username": current_user["username"],
        "email": current_user["email"]
    })


# =====================================================
# 15. Student Route
# RBAC: Only student can access
# =====================================================
@app.route("/student", methods=["GET"])
@token_required
def student(current_user):

    if current_user["role"] != "student":
        return jsonify({"message": "Students only"}), 403

    return jsonify({
        "message": "Welcome Student",
        "username": current_user["username"],
        "email": current_user["email"]
    })


# =====================================================
# 16. My Permissions Route
# Shows current user's permissions
# =====================================================
@app.route("/my_permissions", methods=["GET"])
@token_required
def my_permissions(current_user):

    role = current_user["role"]

    return jsonify({
        "username": current_user["username"],
        "email": current_user["email"],
        "role": role,
        "permissions": permissions[role]
    })


# =====================================================
# 17. View Users Route
# Permission-based authorization
# =====================================================
@app.route("/users", methods=["GET"])
@token_required
def view_users(current_user):

    role = current_user["role"]

    if "view_users" not in permissions[role]:
        return jsonify({"message": "Permission denied"}), 403

    users = []

    for user in users_collection.find(
        {"email": {"$ne": current_user["email"]}},
        {
            "_id": 0,
            "password": 0,
            "encrypted_email": 0,
            "refresh_token_hash": 0
        }
    ):
        users.append(user)

    return jsonify({"users": users})


# =====================================================
# 18. Delete User Route
# Only users with delete_user permission can delete
# =====================================================
@app.route("/delete_user/<email>", methods=["DELETE"])
@token_required
def delete_user(current_user, email):

    role = current_user["role"]

    if "delete_user" not in permissions[role]:
        return jsonify({"message": "Permission denied"}), 403

    result = users_collection.delete_one({"email": email})

    if result.deleted_count == 1:
        return jsonify({
            "message": "User deleted successfully",
            "deleted_user": email
        })

    return jsonify({"message": "User not found"}), 404


# =====================================================
# 19. Hashing Algorithms Demo
# Shows MD5, SHA256, and bcrypt in terminal
# =====================================================
@app.route("/hash_demo", methods=["POST"])
def hash_demo():

    text = request.json["text"]

    md5_hash = hashlib.md5(text.encode()).hexdigest()
    sha256_hash = hashlib.sha256(text.encode()).hexdigest()
    bcrypt_hash = bcrypt.hashpw(text.encode(), bcrypt.gensalt()).decode()

    print("====================================")
    print("Original Text:", text)
    print("MD5:", md5_hash)
    print("SHA256:", sha256_hash)
    print("bcrypt:", bcrypt_hash)
    print("====================================")

    return jsonify({
        "message": "Hashing demo done - check terminal"
    })


# =====================================================
# 20. Logout Route
# Clears JWT cookies and revokes refresh token
# =====================================================
@app.route("/logout", methods=["GET"])
@token_required
def logout(current_user):

    users_collection.update_one(
        {"email": current_user["email"]},
        {"$set": {"refresh_token_hash": None}}
    )

    response = jsonify({"message": "Logged out"})

    response.delete_cookie("access_token")
    response.delete_cookie("refresh_token")

    return response


# =====================================================
# 21. Frontend Pages
# =====================================================
@app.route("/login_page")
def login_page():
    return render_template("login.html")


@app.route("/signup_page")
def signup_page():
    return render_template("signup.html")


@app.route("/dashboard")
def dashboard():

    token = request.cookies.get("access_token")

    if not token:
        return redirect("/login_page")

    try:
        data = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])

        if data["type"] != "access":
            return redirect("/login_page")

    except:
        return redirect("/login_page")

    return render_template("dashboard.html")


# =====================================================
# 22. Run Flask Server
# =====================================================
if __name__ == "__main__":
    app.run(debug=True)