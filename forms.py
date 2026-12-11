"""WTForms definitions: every field is validated on the server."""
from flask_wtf import FlaskForm
from wtforms import PasswordField, StringField
from wtforms.validators import DataRequired, EqualTo, Length, Optional, ValidationError

from models import User
from security.password import validate_password_strength
from security.protection import EMAIL_RE, NAME_RE, USERNAME_RE


def _strip(value):
    return value.strip() if isinstance(value, str) else value


def _check_name(field):
    if not NAME_RE.fullmatch(field.data or ""):
        raise ValidationError("Use letters, spaces, dots, apostrophes or hyphens only (2-80 characters).")


def _check_email(field):
    value = (field.data or "").strip()
    if len(value) > 254 or not EMAIL_RE.fullmatch(value):
        raise ValidationError("Enter a valid email address.")


class _UserForm(FlaskForm):
    """Base class that carries the acting user for context-aware password rules."""

    def __init__(self, *args, user=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = user


class RegistrationForm(_UserForm):
    full_name = StringField("Full name", filters=[_strip], validators=[DataRequired(), Length(2, 80)])
    username = StringField("Username", filters=[_strip], validators=[DataRequired(), Length(3, 30)])
    email = StringField("Email address", filters=[_strip], validators=[DataRequired(), Length(max=254)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])
    confirm_password = PasswordField("Confirm password", validators=[
        DataRequired(), EqualTo("password", message="Passwords do not match.")])

    def validate_full_name(self, field):
        _check_name(field)

    def validate_username(self, field):
        if not USERNAME_RE.fullmatch(field.data or ""):
            raise ValidationError("Use 3-30 letters, numbers, dots, underscores or hyphens.")
        if User.query.filter_by(username=field.data.lower()).first():
            raise ValidationError("That username is already taken.")

    def validate_email(self, field):
        _check_email(field)
        if User.query.filter_by(email=field.data.lower()).first():
            raise ValidationError("An account with this email already exists.")

    def validate_password(self, field):
        problems = validate_password_strength(
            field.data or "", self.username.data or "", self.email.data or "", self.full_name.data or "")
        if problems:
            raise ValidationError(" ".join(problems))


class LoginForm(FlaskForm):
    identifier = StringField("Username or email", filters=[_strip],
                             validators=[DataRequired(), Length(max=254)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])


class TwoFactorForm(FlaskForm):
    code = StringField("Verification code", filters=[_strip], validators=[DataRequired(), Length(6, 20)])


class Setup2FAForm(FlaskForm):
    code = StringField("6-digit code", filters=[_strip], validators=[DataRequired(), Length(6, 6)])


class Disable2FAForm(FlaskForm):
    password = PasswordField("Current password", validators=[DataRequired(), Length(max=128)])
    code = StringField("Authenticator or recovery code", filters=[_strip],
                       validators=[DataRequired(), Length(6, 20)])


class RegenerateCodesForm(FlaskForm):
    password = PasswordField("Current password", validators=[DataRequired(), Length(max=128)])


class ForgotPasswordForm(FlaskForm):
    email = StringField("Email address", filters=[_strip], validators=[DataRequired(), Length(max=254)])

    def validate_email(self, field):
        _check_email(field)


class ResetPasswordForm(_UserForm):
    password = PasswordField("New password", validators=[DataRequired(), Length(max=128)])
    confirm_password = PasswordField("Confirm new password", validators=[
        DataRequired(), EqualTo("password", message="Passwords do not match.")])

    def validate_password(self, field):
        u = self.user
        problems = validate_password_strength(
            field.data or "", u.username if u else "", u.email if u else "", u.full_name if u else "")
        if problems:
            raise ValidationError(" ".join(problems))


class ChangePasswordForm(_UserForm):
    current_password = PasswordField("Current password", validators=[DataRequired(), Length(max=128)])
    new_password = PasswordField("New password", validators=[DataRequired(), Length(max=128)])
    confirm_password = PasswordField("Confirm new password", validators=[
        DataRequired(), EqualTo("new_password", message="Passwords do not match.")])

    def validate_current_password(self, field):
        if not self.user.check_password(field.data or ""):
            raise ValidationError("Current password is incorrect.")

    def validate_new_password(self, field):
        u = self.user
        problems = validate_password_strength(field.data or "", u.username, u.email, u.full_name)
        if u.check_password(field.data or ""):
            problems.append("The new password must be different from the current one.")
        if problems:
            raise ValidationError(" ".join(problems))


class ProfileForm(_UserForm):
    full_name = StringField("Full name", filters=[_strip], validators=[DataRequired(), Length(2, 80)])
    email = StringField("Email address", filters=[_strip], validators=[DataRequired(), Length(max=254)])
    current_password = PasswordField("Current password (needed only to change email)",
                                     validators=[Optional(), Length(max=128)])

    def validate_full_name(self, field):
        _check_name(field)

    def validate_email(self, field):
        _check_email(field)
        other = User.query.filter(User.email == field.data.lower(), User.id != self.user.id).first()
        if other:
            raise ValidationError("Another account already uses this email.")
