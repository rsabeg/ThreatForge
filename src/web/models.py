# NOTE: reconstructed from decompiled __pycache__/models.cpython-38.pyc
# (the literal .py source wasn't available to pull from), cross-checked
# against the CREATE TABLE statements in instance/threatforge.db and
# against how app.py calls these classes. Field names, types, and methods
# match what was recovered; replace with your original file if you still
# have it, to be safe.

from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Alert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    alert_type = db.Column(db.String(50))
    source = db.Column(db.String(100))
    description = db.Column(db.Text)

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.strftime("%H:%M:%S"),
            "alert_type": self.alert_type,
            "source": self.source,
            "description": self.description,
        }
