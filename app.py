from flask import Flask, render_template, redirect, url_for, flash, request
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField, BooleanField
from wtforms.validators import DataRequired, Email, Length, EqualTo
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash

# Initialize Flask app
app = Flask(__name__)

# Configure app settings
# SECRET_KEY: Used to encrypt session data and form tokens
app.config['SECRET_KEY'] = 'your_secret_key'
# DATABASE_URI: Connection string to PostgreSQL database
app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://postgres:<your password>@localhost/validation_app'
# Disable modification tracking to save memory
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Initialize database connection
db = SQLAlchemy(app)

# Initialize login manager to handle user sessions
login_manager = LoginManager(app)
# Redirect unauthorized users to login page
login_manager.login_view = "login"

# -----------------------
# Model - Database Table Structure
# -----------------------
# User model represents users table in database
class User(UserMixin, db.Model):
    # Primary key - unique ID for each user
    id = db.Column(db.Integer, primary_key=True)
    # Email - must be unique, cannot be empty
    email = db.Column(db.String(120), unique=True, nullable=False)
    # Password - stores hashed password, cannot be empty
    password = db.Column(db.String(200), nullable=False)


# Load user from database when they're logged in
# This function is called by Flask-Login to get user info
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# -----------------------
# Forms - HTML form validation
# -----------------------
# Registration form with validation rules
class RegisterForm(FlaskForm):
    # Email field - must be valid email format
    email = StringField("Email", validators=[DataRequired(), Email()])
    # Password field - must be at least 6 characters
    password = PasswordField("Password", validators=[DataRequired(), Length(min=6)])
    # Confirm password - must match password field
    confirm_password = PasswordField("Confirm Password",
        validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField("Register")

# Login form with validation rules
class LoginForm(FlaskForm):
    # Email field - required and must be valid email
    email = StringField("Email", validators=[DataRequired(), Email()])
    # Password field - required
    password = PasswordField("Password", validators=[DataRequired()])
    # Remember me checkbox - keeps user logged in
    remember = BooleanField("Remember Me")
    submit = SubmitField("Login")

# -----------------------
# Routes - URL endpoints
# -----------------------

# Home page - redirects to login
@app.route("/")
def home():
    return redirect(url_for("login"))

# Registration page - creates new user accounts
@app.route("/register", methods=["GET", "POST"])
def register():
    form = RegisterForm()
    # If form is submitted and valid
    if form.validate_on_submit():
        # Check if email already exists in database
        existing_user = User.query.filter_by(email=form.email.data).first()
        if existing_user:
            # Show error message if email is taken
            flash("Email already exists")
            return redirect(url_for("register"))

        # Hash password for security (never store plain text passwords)
        hashed_password = generate_password_hash(form.password.data)
        # Create new user object
        user = User(email=form.email.data, password=hashed_password)
        # Add user to database
        db.session.add(user)
        # Save changes to database
        db.session.commit()

        # Show success message and redirect to login
        flash("Registration successful. Please login.")
        return redirect(url_for("login"))

    # Show registration form (GET request or validation failed)
    return render_template('register.html', form=form, title="Register")

# Login page - authenticates existing users
@app.route("/login", methods=["GET", "POST"])
def login():
    form = LoginForm()
    # If form is submitted and valid
    if form.validate_on_submit():
        # Find user by email in database
        user = User.query.filter_by(email=form.email.data).first()

        # Check if user exists and password matches
        if user and check_password_hash(user.password, form.password.data):
            print(form.remember.data)
            # Log user in (create session)
            login_user(user, remember=form.remember.data)
            # Redirect to dashboard
            return redirect(url_for("dashboard"))
        else:
            # Show error if credentials are wrong
            flash("Invalid credentials")

    # Show login form (GET request or validation failed)
    return render_template('login.html', form=form, title="Login")

# Dashboard - only accessible to logged-in users
@app.route("/dashboard")
@login_required  # Decorator requires user to be logged in
def dashboard():
    # Display welcome message with user's email
    return f"""
    <h2>Dashboard</h2>
    <p>Welcome {current_user.email}</p>
    <a href="{url_for('logout')}">Logout</a>
    """

# Logout - ends user session
@app.route("/logout")
@login_required  # Only logged-in users can log out
def logout():
    # Clear user session
    logout_user()
    # Redirect to login page
    return redirect(url_for("login"))


# Run the application
if __name__ == "__main__":
    # Create database tables if they don't exist
    with app.app_context():
        db.create_all()
    # Start development server with debug mode
    app.run(debug=True)