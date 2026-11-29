from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField, BooleanField
from wtforms.validators import DataRequired, Email, Length, EqualTo, Regexp

class LoginForm(FlaskForm):
    email = StringField('Email Address', validators=[DataRequired(), Email()])
    password = PasswordField('Password', validators=[DataRequired()])
    remember = BooleanField('Remember Me')
    submit = SubmitField('Log In')

class RegisterForm(FlaskForm):
    full_name = StringField('Full Name', validators=[DataRequired(), Length(min=3, max=120)])
    email = StringField('Email Address', validators=[DataRequired(), Email()])
    phone = StringField('Phone Number', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired(), Length(min=6)])
    confirm_password = PasswordField('Confirm Password', validators=[DataRequired(), EqualTo('password')])
    submit = SubmitField('Register Account')

class OTPVerifyForm(FlaskForm):
    otp_code = StringField('6-Digit Security Code', validators=[
        DataRequired(message='Please enter the 6-digit verification code.'),
        Length(min=6, max=6, message='Verification code must be exactly 6 digits.'),
        Regexp(r'^\d{6}$', message='Verification code must contain digits only.')
    ])
    submit = SubmitField('Verify & Sign In')


class ForgotPasswordForm(FlaskForm):
    email = StringField(
        'Email Address',
        filters=[lambda x: x.strip() if isinstance(x, str) else x],
        validators=[
            DataRequired(message='Please enter your email address.'),
            Email(message='Please enter a valid email address.')
        ]
    )
    submit = SubmitField('Send Password Reset Link')


class ResetPasswordForm(FlaskForm):
    password = PasswordField('New Password', validators=[
        DataRequired(message='Please enter a new password.'),
        Length(min=6, message='Password must be at least 6 characters long.')
    ])
    confirm_password = PasswordField('Confirm New Password', validators=[
        DataRequired(message='Please confirm your new password.'),
        EqualTo('password', message='Passwords must match.')
    ])
    submit = SubmitField('Update Password')
