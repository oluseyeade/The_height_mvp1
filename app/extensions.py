import flask_mail
from flask import current_app
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from flask_mail import Connection, Mail


class TimeoutConnection(Connection):
    """
    Flask-Mail Connection subclass that enforces the configured MAIL_TIMEOUT
    on smtplib.SMTP / smtplib.SMTP_SSL sockets without mutating global socket defaults.
    """

    def _get_timeout(self):
        raw_timeout = current_app.config.get('MAIL_TIMEOUT', 15) if current_app else 15
        try:
            timeout_val = float(raw_timeout)
            return timeout_val if timeout_val > 0 else 15.0
        except (TypeError, ValueError):
            return 15.0

    def configure_host(self):
        timeout = self._get_timeout()
        if self.mail.use_ssl:
            host = flask_mail.smtplib.SMTP_SSL(self.mail.server, self.mail.port, timeout=timeout)
        else:
            host = flask_mail.smtplib.SMTP(self.mail.server, self.mail.port, timeout=timeout)

        host.set_debuglevel(int(self.mail.debug))

        if self.mail.use_tls:
            host.starttls()

        if self.mail.username and self.mail.password:
            host.login(self.mail.username, self.mail.password)

        return host

    def __exit__(self, exc_type, exc_value, tb):
        if self.host is not None:
            try:
                self.host.quit()
            except Exception:
                # Safely tear down timed-out or broken sockets without masking the original error
                try:
                    self.host.close()
                except Exception:
                    pass


class TimeoutMail(Mail):
    """Flask-Mail Mail subclass returning TimeoutConnection for SMTP timeout enforcement."""

    def connect(self):
        app = getattr(self, "app", None) or current_app
        try:
            return TimeoutConnection(app.extensions["mail"])
        except KeyError as err:
            raise RuntimeError(
                "The current application was not configured with Flask-Mail"
            ) from err


db = SQLAlchemy()
migrate = Migrate()
login_manager = LoginManager()
csrf = CSRFProtect()
mail = TimeoutMail()

login_manager.login_view = 'auth.login'
login_manager.login_message_category = 'info'
