from flask import Flask, render_template, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin, login_user, LoginManager, login_required, logout_user
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import InputRequired, Length, ValidationError, Email
from flask_bcrypt import Bcrypt
import pyotp
import secrets

app = Flask(__name__)

# configuring the database and secret key

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SECRET_KEY'] = secrets.token_hex(16)

# initializing the database and bcrypt

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)

# login manager setup

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"


# loading the user

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# database table

class User(db.Model, UserMixin):

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    username = db.Column(
        db.String(20),
        nullable=False,
        unique=True
    )

    email = db.Column(
        db.String(100),
        nullable=False,
        unique=True
    )

    password = db.Column(
        db.String(100),
        nullable=False
    )

    secret_token = db.Column(
        db.String(32),
        nullable=False
    )


# registration form

class RegisterForm(FlaskForm):

    username = StringField(

        validators=[
            InputRequired(),
            Length(min=4, max=20)
        ],

        render_kw={
            "placeholder": "Username"
        }
    )

    email = StringField(

        validators=[
            InputRequired(),
            Email()
        ],

        render_kw={
            "placeholder": "Email"
        }
    )

    password = PasswordField(

        validators=[
            InputRequired(),
            Length(min=8, max=20)
        ],

        render_kw={
            "placeholder": "Password"
        }
    )

    submit = SubmitField("Register")

    # checking whether username already exists

    def validate_username(self, username):

        user = User.query.filter_by(
            username=username.data
        ).first()

        if user:

            raise ValidationError(
                "Username already exists"
            )


# login form

class LoginForm(FlaskForm):

    username = StringField(

        validators=[
            InputRequired(),
            Length(min=4, max=20)
        ],

        render_kw={
            "placeholder": "Username"
        }
    )

    password = PasswordField(

        validators=[
            InputRequired(),
            Length(min=8, max=20)
        ],

        render_kw={
            "placeholder": "Password"
        }
    )

    submit = SubmitField("Login")


# otp form

class OTPForm(FlaskForm):

    otp = StringField(

        validators=[
            InputRequired(),
            Length(min=6, max=6)
        ],

        render_kw={
            "placeholder": "Enter OTP"
        }
    )

    submit = SubmitField("Verify OTP")


# home page

@app.route('/')
def home():

    return render_template('home.html')


# registration page

@app.route('/register', methods=['GET', 'POST'])
def register():

    form = RegisterForm()

    if form.validate_on_submit():

        # hashing the password

        hashed_password = bcrypt.generate_password_hash(
            form.password.data
        ).decode('utf-8')

        # generating secret key for otp

        secret = pyotp.random_base32()

        # creating the user object

        user = User(

            username=form.username.data,
            email=form.email.data,
            password=hashed_password,
            secret_token=secret
        )

        # adding user into database

        db.session.add(user)
        db.session.commit()

        flash("Registration Successful")

        return redirect(url_for('login'))

    return render_template(
        'register.html',
        form=form
    )


# login page

@app.route('/login', methods=['GET', 'POST'])
def login():

    form = LoginForm()

    if form.validate_on_submit():

        # checking username

        user = User.query.filter_by(
            username=form.username.data
        ).first()

        if user:

            # checking password

            if bcrypt.check_password_hash(
                user.password,
                form.password.data
            ):

                # generating otp

                totp = pyotp.TOTP(
                    user.secret_token
                )

                otp = totp.now()

                print("OTP :", otp)

                # logging in the user

                login_user(user)

                flash("Login Successful")

                return redirect(
                    url_for('dashboard')
                )

            else:

                flash("Wrong Password")

        else:

            flash("User does not exist")

    return render_template(
        'login.html',
        form=form
    )


# dashboard page

@app.route('/dashboard')
@login_required
def dashboard():

    return render_template(
        'dashboard.html'
    )


# logout page

@app.route('/logout')
@login_required
def logout():

    logout_user()

    flash("Logged out Successfully")

    return redirect(
        url_for('login')
    )


# creating the database

with app.app_context():

    db.create_all()


# running the flask app

if __name__ == "__main__":

    app.run(debug=True)