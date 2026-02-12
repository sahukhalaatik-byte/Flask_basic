import json
import os
from flask import Flask, render_template, redirect, url_for, request, jsonify
from flask_login import UserMixin, login_user, LoginManager, login_required, logout_user, current_user
from flask_bcrypt import Bcrypt

app = Flask(__name__)
app.config['SECRET_KEY'] = 'thisisasecretkey'

bcrypt = Bcrypt(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

DATA_FILE = "users.json"

def load_users():
    if not os.path.exists(DATA_FILE):
        return []
    with open(DATA_FILE, "r") as f:
        return json.load(f)


def save_users(users):
    with open(DATA_FILE, "w") as f:
        json.dump(users, f, indent=4)


def find_user(username):
    users = load_users()
    for user in users:
        if user["username"] == username:
            return user
    return None


class User(UserMixin):
    def __init__(self, id, username):
        self.id = id
        self.username = username


@login_manager.user_loader
def load_user(user_id):
    users = load_users()
    for user in users:
        if str(user["id"]) == str(user_id):
            return User(user["id"], user["username"])
    return None



@app.route('/')
def home():
    return render_template("home.html")


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        if find_user(username):
            return "Username already exists!"

        hashed_password = bcrypt.generate_password_hash(password).decode("utf-8")

        users = load_users()
        new_user = {
            "id": len(users) + 1,
            "username": username,
            "password": hashed_password
        }

        users.append(new_user)
        save_users(users)

        return redirect(url_for("login"))

    return render_template("register.html")


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        user_data = find_user(username)

        if user_data and bcrypt.check_password_hash(user_data["password"], password):
            user = User(user_data["id"], user_data["username"])
            login_user(user)
            return redirect(url_for("dashboard"))

        return "Invalid credentials!"

    return render_template("login.html")


@app.route('/dashboard')
@login_required
def dashboard():
    return render_template("dashboard.html", username=current_user.username)


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


@app.route('/api/users')
def get_users():
    return jsonify(load_users())


if __name__ == '__main__':
    app.run(debug=True, port=5002)
