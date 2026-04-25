# =====================================================
# 1. Imports
# =====================================================
from flask import Flask, request, jsonify, session, render_template, redirect
from flask_session import Session
from pymongo import MongoClient
from cryptography.fernet import Fernet
import bcrypt
import hashlib
import jwt
import datetime
import re


# =====================================================
# 2. Security Keys
# =====================================================
PEPPER = "mysupersecretpepper123"

AES_KEY = Fernet.generate_key()
cipher = Fernet(AES_KEY)


# =====================================================
# 3. Flask App Configuration
# =====================================================
app = Flask(__name__)
app.config["SECRET_KEY"] = "supersecretkey"
app.config["SESSION_TYPE"] = "filesystem"

Session(app)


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
    return cipher.encrypt(data.encode())


def decrypt_data(encrypted_data):
    return cipher.decrypt(encrypted_data).decode()


# =====================================================
# 7. Input Validation Functions
# =====================================================
def is_valid_email(email):
    pattern = r"^[\w\.-]+@[\w\.-]+\.\w+$"
    return re.match(pattern, email) is not None


def is_valid_password(password):
    return len(password) >= 6


# =====================================================
# 8. Signup Route
# Creates a new user, hashes password, encrypts email,
# stores user in database, and starts a session
# =====================================================
@app.route("/signup", methods=["POST"])
def signup():
    username = request.json["username"]
    password = request.json["password"]
    role = request.json.get("role", "student")

    if not is_valid_email(username):
        return jsonify({"message": "Invalid email format"}), 400

    if not is_valid_password(password):
        return jsonify({"message": "Password must be at least 6 characters"}), 400

    if users_collection.find_one({"username": username}):
        return jsonify({"message": "User already exists"}), 400

    password_peppered = password + PEPPER
    hashed = bcrypt.hashpw(password_peppered.encode(), bcrypt.gensalt())

    print("Original Password:", password)
    print("After Pepper:", password_peppered)
    print("Hashed Password:", hashed)

    user = {
        "username": username,
        "encrypted_email": encrypt_data(username),
        "password": hashed,
        "role": role
    }

    users_collection.insert_one(user)

    new_user = users_collection.find_one({"username": username})

    session["user_id"] = str(new_user["_id"])
    session["username"] = new_user["username"]
    session["role"] = new_user["role"]

    return jsonify({
        "message": "User created",
        "role": role
    })


# =====================================================
# 9. Login Route
# Checks user credentials, starts a session,
# and generates access and refresh tokens
# =====================================================
@app.route("/login", methods=["POST"])
def login():
    username = request.json["username"]
    password = request.json["password"]

    if not is_valid_email(username):
        return jsonify({"message": "Invalid email format"}), 400

    user = users_collection.find_one({"username": username})

    if user:
        password_peppered = password + PEPPER

        if bcrypt.checkpw(password_peppered.encode(), user["password"]):
            session["user_id"] = str(user["_id"])
            session["username"] = user["username"]
            session["role"] = user["role"]

            access_token = jwt.encode({
                "username": user["username"],
                "role": user["role"],
                "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=5)
            }, app.config["SECRET_KEY"], algorithm="HS256")

            refresh_token = jwt.encode({
                "username": user["username"],
                "exp": datetime.datetime.utcnow() + datetime.timedelta(days=7)
            }, app.config["SECRET_KEY"], algorithm="HS256")

            return jsonify({
                "message": "Login successful",
                "role": user["role"],
                "access_token": access_token,
                "refresh_token": refresh_token
            })

    return jsonify({"message": "Invalid credentials"}), 401


# =====================================================
# 10. Refresh Token Route
# Generates a new access token using a valid refresh token
# =====================================================
@app.route("/refresh", methods=["POST"])
def refresh():
    refresh_token = request.json["refresh_token"]

    try:
        data = jwt.decode(
            refresh_token,
            app.config["SECRET_KEY"],
            algorithms=["HS256"]
        )

        new_access_token = jwt.encode({
            "username": data["username"],
            "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=5)
        }, app.config["SECRET_KEY"], algorithm="HS256")

        return jsonify({
            "access_token": new_access_token
        })

    except:
        return jsonify({"message": "Invalid or expired refresh token"}), 401


# =====================================================
# 11. Profile Route
# Protected route for logged-in users
# =====================================================
@app.route("/profile", methods=["GET"])
def profile():
    if "user_id" not in session:
        return jsonify({"message": "Unauthorized"}), 401

    return jsonify({
        "message": "Welcome",
        "user": session["username"],
        "role": session["role"]
    })


# =====================================================
# 12. Admin Route
# RBAC route: only admin users can access
# =====================================================
@app.route("/admin", methods=["GET"])
def admin():
    if "user_id" not in session:
        return jsonify({"message": "Unauthorized"}), 401

    if session["role"] != "admin":
        return jsonify({"message": "Access denied"}), 403

    return jsonify({
        "message": "Welcome Admin",
        "user": session["username"]
    })


# =====================================================
# 13. Student Route
# RBAC route: only student users can access
# =====================================================
@app.route("/student", methods=["GET"])
def student():
    if "user_id" not in session:
        return jsonify({"message": "Unauthorized"}), 401

    if session["role"] != "student":
        return jsonify({"message": "Students only"}), 403

    return jsonify({
        "message": "Welcome Student",
        "user": session["username"]
    })


# =====================================================
# 14. My Permissions Route
# Shows the current user's role and permissions
# =====================================================
@app.route("/my_permissions", methods=["GET"])
def my_permissions():
    if "user_id" not in session:
        return jsonify({"message": "Unauthorized"}), 401

    role = session["role"]

    return jsonify({
        "user": session["username"],
        "role": role,
        "permissions": permissions[role]
    })


# =====================================================
# 15. View Users Route
# Permission-based route: only users with view_users
# permission can access this route
# =====================================================
@app.route("/users", methods=["GET"])
def view_users():
    if "user_id" not in session:
        return jsonify({"message": "Unauthorized"}), 401

    role = session["role"]

    if "view_users" not in permissions[role]:
        return jsonify({"message": "Permission denied"}), 403

    users = []

    for user in users_collection.find(
        {"username": {"$ne": session["username"]}},
        {"_id": 0, "password": 0, "encrypted_email": 0}
    ):
        users.append(user)

    return jsonify({
        "users": users
    })


# =====================================================
# 16. Delete User Route
# Permission-based route: only users with delete_user
# permission can delete users
# =====================================================
@app.route("/delete_user/<username>", methods=["DELETE"])
def delete_user(username):
    if "user_id" not in session:
        return jsonify({"message": "Unauthorized"}), 401

    role = session["role"]

    if "delete_user" not in permissions[role]:
        return jsonify({"message": "Permission denied"}), 403

    result = users_collection.delete_one({"username": username})

    if result.deleted_count == 1:
        return jsonify({
            "message": "User deleted successfully",
            "deleted_user": username
        })

    return jsonify({"message": "User not found"}), 404


# =====================================================
# 17. Logout Route
# Clears the session and logs the user out
# =====================================================
@app.route("/logout", methods=["GET"])
def logout():
    session.clear()
    return jsonify({"message": "Logged out"})


# =====================================================
# 18. Frontend Pages
# These routes render HTML pages
# =====================================================
@app.route("/login_page")
def login_page():
    return render_template("login.html")


@app.route("/signup_page")
def signup_page():
    return render_template("signup.html")


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect("/login_page")

    return render_template("dashboard.html")
# =====================================================
# Hashing Algorithms Demo Route
# Shows different hashing algorithms for comparison
# =====================================================
@app.route("/hash_demo", methods=["POST"])
def hash_demo():

    text = request.json["text"]

    md5_hash = hashlib.md5(text.encode()).hexdigest()
    sha256_hash = hashlib.sha256(text.encode()).hexdigest()

    bcrypt_hash = bcrypt.hashpw(text.encode(), bcrypt.gensalt()).decode()

    return jsonify({
        "original_text": text,
        "MD5": md5_hash,
        "SHA256": sha256_hash,
        "bcrypt": bcrypt_hash
    })
# =====================================================
# 19. Run Flask Server
# =====================================================
if __name__ == "__main__":
    app.run(debug=True)