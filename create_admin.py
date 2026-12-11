"""Create the first administrator securely:   python create_admin.py"""
import getpass
import sys

from app import create_app
from extensions import db
from models import ROLE_ADMIN, User
from security.audit import log_event
from security.password import validate_password_strength
from security.protection import EMAIL_RE, NAME_RE, USERNAME_RE


def main():
    app = create_app()
    with app.app_context():
        print("=== SecureGate: create administrator ===")
        full_name = input("Full name: ").strip()
        username = input("Username: ").strip().lower()
        email = input("Email: ").strip().lower()
        if not NAME_RE.fullmatch(full_name):
            sys.exit("Invalid full name.")
        if not USERNAME_RE.fullmatch(username):
            sys.exit("Invalid username (3-30 letters, numbers, . _ -).")
        if not EMAIL_RE.fullmatch(email):
            sys.exit("Invalid email address.")
        if User.query.filter((User.username == username) | (User.email == email)).first():
            sys.exit("A user with that username or email already exists.")
        password = getpass.getpass("Password (min 12 chars, hidden): ")
        if password != getpass.getpass("Confirm password: "):
            sys.exit("Passwords do not match.")
        problems = validate_password_strength(password, username, email, full_name)
        if problems:
            sys.exit("Password rejected: " + " ".join(problems))

        admin = User(full_name=full_name, username=username, email=email, role=ROLE_ADMIN)
        admin.set_password(password)
        db.session.add(admin)
        db.session.commit()
        log_event("admin_created", f"Administrator {username} created from the command line", user=admin)
        print(f"Administrator '{username}' created. Sign in at http://127.0.0.1:5000/admin/login")
        print("Tip: enable two-factor authentication for this account straight away.")


if __name__ == "__main__":
    main()
