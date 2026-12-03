
import os
import io
import base64
import pyotp
import qrcode
import re
from functools import wraps
from datetime import datetime, timedelta
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from sqlalchemy import event

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    abort,
    session
)

from flask_sqlalchemy import SQLAlchemy

from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    login_required,
    logout_user,
    current_user
)

from flask_wtf.csrf import CSRFProtect

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


# --------------------------------------------------
# 1. APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "development-key-change-before-deployment"
)

app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///secure_records.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# Session and cookie security
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get(
    "COOKIE_SECURE", "False"
).lower() == "true"


db = SQLAlchemy(app)

def enable_sqlite_foreign_keys(connection, connection_record):

    cursor = connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


with app.app_context():
    event.listen(
        db.engine,
        "connect",
        enable_sqlite_foreign_keys
    )


from sqlalchemy import event




login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access this page."

csrf = CSRFProtect(app)

# Rate limiting protection
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[]
)
# HTTP Security Headers
@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "SAMEORIGIN"

    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'self'"
    )

    return response

# --------------------------------------------------
# 2. DATABASE MODELS
# --------------------------------------------------

class User(UserMixin, db.Model):

    id = db.Column(db.Integer, primary_key=True)

    username = db.Column(
        db.String(80),
        unique=True,
        nullable=False
    )

    email = db.Column(
        db.String(120),
        unique=True,
        nullable=False
    )

    password = db.Column(
        db.String(255),
        nullable=False
    )

    role = db.Column(
        db.String(20),
        default="user",
        nullable=False
    )

    # Two-Factor Authentication
    totp_secret = db.Column(
        db.String(32),
        nullable=True
    )

    totp_enabled = db.Column(
        db.Boolean,
        default=False,
        nullable=False
    )

    totp_failed_attempts = db.Column(
        db.Integer,
        default=0,
        nullable=False
    )

    totp_locked_until = db.Column(
        db.DateTime,
        nullable=True
    )


class AuditLog(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=True
    )

    action = db.Column(
        db.String(100),
        nullable=False
    )

    details = db.Column(
        db.String(255),
        nullable=True
    )

    timestamp = db.Column(
        db.DateTime,
        server_default=db.func.current_timestamp()
    )

    user = db.relationship("User")
class Record(db.Model):

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    title = db.Column(
        db.String(120),
        nullable=False
    )

    description = db.Column(
        db.Text,
        nullable=False
    )

    owner_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        server_default=db.func.current_timestamp()
    )

    owner = db.relationship("User")

# --------------------------------------------------
# 3. USER SESSION MANAGEMENT
# --------------------------------------------------

@login_manager.user_loader
def load_user(user_id):

    return db.session.get(User, int(user_id))


# --------------------------------------------------
# 4. AUDIT LOGGING
# --------------------------------------------------

def log_action(action, details=""):

    user_id = (
        current_user.id
        if current_user.is_authenticated
        else None
    )

    audit_entry = AuditLog(
        user_id=user_id,
        action=action,
        details=details
    )

    db.session.add(audit_entry)
    db.session.commit()

# --------------------------------------------------
# PASSWORD SECURITY VALIDATION
# --------------------------------------------------

def validate_password(password, username="", email=""):

    if len(password) < 12:
        return "Password must contain at least 12 characters."

    if not any(char.isupper() for char in password):
        return "Password must contain at least one uppercase letter."

    if not any(char.islower() for char in password):
        return "Password must contain at least one lowercase letter."

    if not any(char.isdigit() for char in password):
        return "Password must contain at least one number."

    if not any(not char.isalnum() and not char.isspace() for char in password):
        return "Password must contain at least one special character."

    if any(char.isspace() for char in password):
        return "Password must not contain spaces."

    if username and username.lower() in password.lower():
        return "Password must not contain your username."

    email_name = email.split("@")[0].lower()

    if email_name and email_name in password.lower():
        return "Password must not contain your email username."

    return None
# --------------------------------------------------
# 5. ADMIN ACCESS DECORATOR
# --------------------------------------------------

def admin_required(function):

    @wraps(function)
    @login_required
    def decorated_function(*args, **kwargs):

        if current_user.role != "admin":
            abort(403)

        return function(*args, **kwargs)

    return decorated_function


@app.route("/admin/audit-logs")
@admin_required
def audit_logs():

    logs = AuditLog.query.order_by(
        AuditLog.timestamp.desc()
    ).all()

    return render_template(
        "audit_logs.html",
        logs=logs
    )

# --------------------------------------------------
# 6. HOME PAGE
# --------------------------------------------------

@app.route("/")
def home():

    return render_template("index.html")


# --------------------------------------------------
# 7. USER REGISTRATION
# --------------------------------------------------


@app.route("/register", methods=["GET", "POST"])
@limiter.limit("3 per hour")
def register():

    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash("Please complete all fields.", "error")
            return redirect(url_for("register"))

        password_error = validate_password(
            password,
            username,
            email
        )

        if password_error:
            flash(password_error, "error")
            return redirect(url_for("register"))

        existing_user = User.query.filter(
            (User.username == username) |
            (User.email == email)
        ).first()

        if existing_user:
            flash(
                "Username or email is already registered.",
                "error"
            )
            return redirect(url_for("register"))

        new_user = User(
            username=username,
            email=email,
            password=generate_password_hash(password),
            role="user"
        )

        db.session.add(new_user)
        db.session.commit()

        log_action(
            "User registered",
            f"New account created: {username}"
        )

        flash(
            "Account created successfully. Please log in.",
            "success"
        )

        return redirect(url_for("login"))

    return render_template("register.html")




# --------------------------------------------------
# 8. USER LOGIN
# --------------------------------------------------


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        user = User.query.filter_by(email=email).first()

        if user and check_password_hash(user.password, password):

            if user.totp_enabled:
                session["pending_2fa_user_id"] = user.id
                return redirect(url_for("verify_2fa"))

            login_user(user)
            

            log_action(
                "User login",
                f"Successful login: {user.username}"
            )

            return redirect(url_for("dashboard"))

        flash("Invalid email or password.", "error")

    return render_template("login.html")



@app.route("/verify-2fa", methods=["GET", "POST"])
@limiter.limit("5 per minute")
def verify_2fa():
    user_id = session.get("pending_2fa_user_id")

    if not user_id:
        flash("Please log in first.", "error")
        return redirect(url_for("login"))

    user = db.session.get(User, user_id)

    if not user or not user.totp_enabled or not user.totp_secret:
        session.pop("pending_2fa_user_id", None)
        flash("Two-factor verification could not be completed. Please log in again.", "error")
        return redirect(url_for("login"))

    now = datetime.utcnow()

    # Check whether the account is temporarily locked
    if user.totp_locked_until and user.totp_locked_until > now:
        session.pop("pending_2fa_user_id", None)
        flash("Too many incorrect attempts. Please try again in 15 minutes.", "error")
        return redirect(url_for("login"))

    # Reset an expired lockout
    if user.totp_locked_until and user.totp_locked_until <= now:
        user.totp_failed_attempts = 0
        user.totp_locked_until = None
        db.session.commit()

    if request.method == "POST":
        code = request.form.get("code", "").strip()

        if pyotp.TOTP(user.totp_secret).verify(code, valid_window=1):
            user.totp_failed_attempts = 0
            user.totp_locked_until = None
            db.session.commit()

            session.pop("pending_2fa_user_id", None)
            login_user(user)
       

            log_action(
                "Two-factor login successful",
                f"Successful 2FA login: {user.username}"
            )

            return redirect(url_for("dashboard"))

        # Record an incorrect authentication code
        user.totp_failed_attempts += 1

        if user.totp_failed_attempts >= 5:
            user.totp_locked_until = now + timedelta(minutes=15)
            db.session.commit()

            session.pop("pending_2fa_user_id", None)

            flash(
                "Too many incorrect attempts. Your account is temporarily locked for 15 minutes.",
                "error"
            )
            return redirect(url_for("login"))

        remaining = 5 - user.totp_failed_attempts
        db.session.commit()

        flash(
            f"Invalid authentication code. You have {remaining} attempts remaining.",
            "error"
        )

    return render_template("verify_2fa.html")



# --------------------------------------------------
# 9. USER DASHBOARD
# --------------------------------------------------

@app.route("/dashboard")
@login_required
def dashboard():

    return render_template("dashboard.html")


# --------------------------------------------------
# 10. USER LOGOUT
# --------------------------------------------------

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    log_action(
        "User logout",
        f"User logged out: {current_user.username}"
    )

    logout_user()

    flash("You have been logged out.", "success")

    return redirect(url_for("home"))

@app.route("/setup-2fa", methods=["GET", "POST"])
@login_required
def setup_2fa():
    if current_user.totp_enabled:
        flash("Two-factor authentication is already enabled.", "info")
        return redirect(url_for("dashboard"))

    if request.method == "GET":
        secret = pyotp.random_base32()
        session["2fa_setup_secret"] = secret

        totp = pyotp.TOTP(secret)
        provisioning_uri = totp.provisioning_uri(
            name=current_user.email,
            issuer_name="SecurePortal"
        )

        qr = qrcode.make(provisioning_uri)
        buffer = io.BytesIO()
        qr.save(buffer, format="PNG")

        qr_code = base64.b64encode(buffer.getvalue()).decode("utf-8")

        return render_template(
            "setup_2fa.html",
            qr_code=qr_code
        )

    secret = session.get("2fa_setup_secret")
    code = request.form.get("code", "").strip()

    if not secret:
        flash("Please restart the two-factor setup process.", "error")
        return redirect(url_for("setup_2fa"))

    if pyotp.TOTP(secret).verify(code, valid_window=1):
        current_user.totp_secret = secret
        current_user.totp_enabled = True
        db.session.commit()

        session.pop("2fa_setup_secret", None)

        log_action("Two-factor authentication enabled")
        flash("Two-factor authentication enabled successfully.", "success")
        return redirect(url_for("dashboard"))

    flash("Invalid authentication code. Please try again.", "error")
    return redirect(url_for("setup_2fa"))
# --------------------------------------------------
# 11. VIEW RECORDS
# --------------------------------------------------

@app.route("/records")
@login_required
def records():

    if current_user.role == "admin":

        all_records = Record.query.order_by(
            Record.created_at.desc()
        ).all()

    else:

        all_records = Record.query.filter_by(
            owner_id=current_user.id
        ).order_by(
            Record.created_at.desc()
        ).all()

    return render_template(
        "records.html",
        records=all_records
    )


# --------------------------------------------------
# 12. ADD RECORD
# --------------------------------------------------

@app.route("/records/add", methods=["GET", "POST"])
@login_required
def add_record():

    if request.method == "POST":

        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()

        # Check required fields
        if not title or not description:
            flash("Please complete all fields.", "error")
            return redirect(url_for("add_record"))

        # Validate title length
        if len(title) > 120:
            flash(
                "The record title must be 120 characters or fewer.",
                "error"
            )
            return redirect(url_for("add_record"))

        # Validate description length
        if len(description) > 5000:
            flash(
                "The record description must be 5000 characters or fewer.",
                "error"
            )
            return redirect(url_for("add_record"))

        # Create database record
        new_record = Record(
            title=title,
            description=description,
            owner_id=current_user.id
        )

        db.session.add(new_record)
        db.session.commit()

        # Record security audit event
        log_action(
            "Record created",
            f"Record ID: {new_record.id}"
        )

        flash("Record added successfully.", "success")

        return redirect(url_for("records"))

    return render_template("add_record.html")




# --------------------------------------------------
# SUPPORT REQUEST SUBMISSION
# --------------------------------------------------

@app.route("/requests/submit", methods=["GET", "POST"])
@login_required
def submit_request():

    if request.method == "POST":

        category = request.form.get("category", "").strip()
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()

        # Validate category
        if category not in REQUEST_CATEGORIES:
            flash("Please select a valid request category.", "error")
            return redirect(url_for("submit_request"))

        # Check required fields
        if not title or not description:
            flash("Please complete all fields.", "error")
            return redirect(url_for("submit_request"))

        # Validate title length
        if len(title) > 120:
            flash("Your title must be 120 characters or fewer.", "error")
            return redirect(url_for("submit_request"))

        # Validate description length
        if len(description) > 5000:
            flash(
                "Your description must be 5000 characters or fewer.",
                "error"
            )
            return redirect(url_for("submit_request"))

        # Create support request
        new_request = SupportRequest(
            category=category,
            title=title,
            description=description,
            user_id=current_user.id
        )

        db.session.add(new_request)
        db.session.commit()

        # Record audit event
        log_action(
            "Support request submitted",
            f"Request ID: {new_request.id}; Category: {category}"
        )

        flash("Your support request has been submitted.", "success")

        return redirect(url_for("my_requests"))

    return render_template(
        "submit_request.html",
        categories=REQUEST_CATEGORIES
    )



# --------------------------------------------------
# VIEW THE LOGGED-IN USER'S REQUESTS
# --------------------------------------------------

@app.route("/my-requests")
@login_required
def my_requests():

    user_requests = SupportRequest.query.filter_by(
        user_id=current_user.id
    ).order_by(
        SupportRequest.created_at.desc()
    ).all()

    return render_template(
        "my_requests.html",
        requests=user_requests
    )


@app.route("/requests/delete/<int:request_id>", methods=["POST"])
@login_required
def delete_request(request_id):

    submitted_request = SupportRequest.query.filter_by(
        id=request_id,
        user_id=current_user.id
    ).first_or_404()

    db.session.delete(submitted_request)
    db.session.commit()

    log_action(
        "Support request deleted",
        f"Request ID: {request_id}"
    )

    flash("Your support request has been deleted.", "success")

    return redirect(url_for("my_requests"))

# --------------------------------------------------
# VIEW AN INDIVIDUAL SUPPORT REQUEST
# --------------------------------------------------

@app.route("/requests/<int:request_id>")
@login_required
def view_request(request_id):

    support_request = db.session.get(
        SupportRequest,
        request_id
    )

    if support_request is None:
        abort(404)

    if (
        current_user.role != "admin"
        and support_request.user_id != current_user.id
    ):
        abort(403)

    return render_template(
        "view_request.html",
        support_request=support_request
    )


# --------------------------------------------------
# 13. VIEW INDIVIDUAL RECORD
# --------------------------------------------------

@app.route("/records/<int:record_id>")
@login_required
def view_record(record_id):

    record = db.session.get(Record, record_id)

    if record is None:
        abort(404)

    if (
        current_user.role != "admin"
        and record.owner_id != current_user.id
    ):

        abort(403)

    return render_template(
        "view_record.html",
        record=record
    )


# --------------------------------------------------
# 14. EDIT RECORD
# --------------------------------------------------

@app.route(
    "/records/<int:record_id>/edit",
    methods=["GET", "POST"]
)
@login_required
def edit_record(record_id):

    record = db.session.get(Record, record_id)

    if record is None:
        abort(404)

    if (
        current_user.role != "admin"
        and record.owner_id != current_user.id
    ):

        abort(403)

    if request.method == "POST":

        title = request.form.get(
            "title", ""
        ).strip()

        description = request.form.get(
            "description", ""
        ).strip()

        if not title or not description:

            flash(
                "Please complete all fields.",
                "error"
            )

            return redirect(
                url_for("edit_record", record_id=record.id)
            )

        if len(title) > 120:

            flash(
                "The record title must be 120 characters or fewer.",
                "error"
            )

            return redirect(
                url_for("edit_record", record_id=record.id)
            )

        record.title = title
        record.description = description

        db.session.commit()

        log_action(
            "Record updated",
            f"Record ID: {record.id}"
        )

        flash("Record updated successfully.", "success")

        return redirect(
            url_for("view_record", record_id=record.id)
        )

    return render_template(
        "edit_record.html",
        record=record
    )


# --------------------------------------------------
# 15. DELETE RECORD
# --------------------------------------------------

@app.route(
    "/records/<int:record_id>/delete",
    methods=["POST"]
)
@login_required
def delete_record(record_id):

    record = db.session.get(Record, record_id)

    if record is None:
        abort(404)

    if (
        current_user.role != "admin"
        and record.owner_id != current_user.id
    ):

        abort(403)

    record_id_to_delete = record.id

    db.session.delete(record)
    db.session.commit()

    log_action(
        "Record deleted",
        f"Record ID: {record_id_to_delete}"
    )

    flash("Record deleted successfully.", "success")

    return redirect(url_for("records"))


# --------------------------------------------------
# 16. ADMIN DASHBOARD
# --------------------------------------------------

@app.route("/admin")
@admin_required
def admin_dashboard():

    users = User.query.order_by(
        User.username
    ).all()

    all_records = Record.query.order_by(
        Record.created_at.desc()
    ).all()

    return render_template(
        "admin.html",
        users=users,
        records=all_records
    )


# --------------------------------------------------
# 17. ADMIN USER ROLE MANAGEMENT
# --------------------------------------------------

@app.route(
    "/admin/users/<int:user_id>/role",
    methods=["POST"]
)
@admin_required
def change_user_role(user_id):

    user = db.session.get(User, user_id)

    if user is None:
        abort(404)

    if user.id == current_user.id:

        flash(
            "You cannot change your own administrator role.",
            "error"
        )

        return redirect(url_for("admin_dashboard"))

    new_role = request.form.get("role", "")

    if new_role not in ["user", "admin"]:

        flash("Invalid role selected.", "error")

        return redirect(url_for("admin_dashboard"))

    user.role = new_role
    db.session.commit()

    log_action(
        "User role changed",
        f"User ID: {user.id}, new role: {new_role}"
    )

    flash("User role updated successfully.", "success")

    return redirect(url_for("admin_dashboard"))


# --------------------------------------------------
# ADMIN VIEW ALL SUPPORT REQUESTS
# --------------------------------------------------

@app.route("/admin/requests")
@admin_required
def admin_requests():

    all_requests = SupportRequest.query.order_by(
        SupportRequest.created_at.desc()
    ).all()

    return render_template(
        "admin_requests.html",
        requests=all_requests,
        statuses=REQUEST_STATUSES
    )


# --------------------------------------------------
# ADMIN UPDATE REQUEST STATUS
# --------------------------------------------------

@app.route(
    "/admin/requests/<int:request_id>/status",
    methods=["POST"]
)
@admin_required
def update_request_status(request_id):

    support_request = db.session.get(
        SupportRequest,
        request_id
    )

    if support_request is None:
        abort(404)

    new_status = request.form.get("status", "")

    if new_status not in REQUEST_STATUSES:
        abort(400)

    support_request.status = new_status
    db.session.commit()

    log_action(
        "Support request status updated",
        f"Request ID: {support_request.id}; Status: {new_status}"
    )

    flash("Request status updated successfully.", "success")

    return redirect(url_for("admin_requests"))


# --------------------------------------------------
# 18. VIEW AUDIT LOGS
# --------------------------------------------------


class SupportRequest(db.Model):

    id = db.Column(db.Integer, primary_key=True)

    category = db.Column(
        db.String(50),
        nullable=False
    )

    title = db.Column(
        db.String(120),
        nullable=False
    )

    description = db.Column(
        db.Text,
        nullable=False
    )

    status = db.Column(
        db.String(30),
        default="Pending",
        nullable=False
    )

    user_id = db.Column(
        db.Integer,
        db.ForeignKey("user.id"),
        nullable=False
    )

    created_at = db.Column(
        db.DateTime,
        server_default=db.func.current_timestamp()
    )

    user = db.relationship(
        "User",
        backref="support_requests"
    )


REQUEST_CATEGORIES = [
    "Wellbeing",
    "Academic Support",
    "Financial Concerns",
    "Disability Support",
    "Accommodation Issues"
]

REQUEST_STATUSES = [
    "Pending",
    "In Progress",
    "Approved",
    "Rejected",
    "Completed"
]


# --------------------------------------------------
# 19. CREATE DATABASE TABLES
# --------------------------------------------------

with app.app_context():

    db.create_all()


# --------------------------------------------------
# 20. RUN APPLICATION
# --------------------------------------------------

if __name__ == "__main__":
    app.run(debug=False)


    