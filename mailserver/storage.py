import hashlib
import json
import os
import sqlite3
import threading
import hmac
from dataclasses import dataclass
from typing import ClassVar

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password BLOB NOT NULL,
    salt BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    owner INTEGER NOT NULL REFERENCES users(id),
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    attachments TEXT NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0,
    deleted INTEGER NOT NULL DEFAULT 0
);
"""


def pbkd_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)


# turn attachments to string for easy compare
def attachments(attachments):
    items = [
        {"name": a["name"], "size": a["size"], "sha256": a["sha256"]}
        for a in attachments  # for each attachment only keep these fields as dict
    ]
    return json.dumps(items, sort_keys=True, separators=(",", ":"))


class Model:
    """
    Base class for User and Message: holds the one shared DB.

    Set it once at startup, before using any model:
        Model.initialize("data/a.test.db")
    ClassVar means it belongs to the class, not to each object, so every
    User and Message shares the same connection and lock.
    """

    db: ClassVar[sqlite3.Connection]
    lock: ClassVar[threading.Lock]

    @classmethod
    def initialize(cls, path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        Model.db = sqlite3.connect(path, check_same_thread=False)
        Model.db.execute(
            "PRAGMA foreign_keys = ON"
        )  # SQLite ignores REFERENCES unless this is on, per connection
        Model.lock = threading.Lock()
        with Model.lock, Model.db:
            Model.db.executescript(SCHEMA)


@dataclass
class User(Model):
    id: int
    username: str

    @classmethod
    def create(cls, username, password):
        salt = os.urandom(16)
        hashed = pbkd_hash(password, salt)

        try:
            with Model.lock, Model.db:
                result = Model.db.execute(
                    "INSERT INTO users (username, password, salt) VALUES (?, ?, ?)",
                    (username, hashed, salt),  # use placeholders to avoid SQL injection
                )
            assert result.lastrowid is not None
            return cls(id=result.lastrowid, username=username)
        except sqlite3.IntegrityError:
            return None

    @classmethod
    def authenticate_user(cls, username, password):
        """Returns the User if the password is right, otherwise None."""
        with Model.lock, Model.db:
            row = Model.db.execute(
                "SELECT id, password, salt FROM users WHERE username = ?", (username,)
            ).fetchone()

        if row is None:
            return None

        user_id, stored_hash, salt = row
        if hmac.compare_digest(stored_hash, pbkd_hash(password, salt)):
            return cls(id=user_id, username=username)
        return None

    def list_mail(self):
        with Model.lock, Model.db:
            rows = Model.db.execute(
                "SELECT id, sender, recipient, subject, is_read FROM messages WHERE owner = ? AND deleted = 0",
                (self.id,),
            ).fetchall()

        return [
            {
                "id": row[0],
                "sender": row[1],
                "recipient": row[2],
                "subject": row[3],
                "is_read": bool(row[4]),
            }
            for row in rows
        ]


@dataclass
class Message(Model):
    id: str
    sender: str
    recipient: str
    owner: int
    subject: str
    body: str
    attachments: list
    is_read: bool = False
    deleted: bool = False

    COLUMNS: ClassVar[str] = (
        "id, sender, recipient, owner, subject, body, attachments, is_read, deleted"
    )

    @classmethod
    def from_row(cls, row):
        # row must be selected in COLUMNS order
        return cls(
            id=row[0],
            sender=row[1],
            recipient=row[2],
            owner=row[3],
            subject=row[4],
            body=row[5],
            attachments=json.loads(row[6]),
            is_read=bool(row[7]),
            deleted=bool(row[8]),
        )

    @classmethod
    def store(
        cls, msg_id, sender, recipient, owner_id, subject, body, attachments_list
    ):
        """
        Returns (status, message):
            ("stored", Message)     new message saved
            ("duplicate", Message)  same id and same content already saved; the saved copy
            ("conflict", None)      same id but different content
        """
        attachments_str = attachments(attachments_list)

        with Model.lock, Model.db:
            row = Model.db.execute(
                f"SELECT {cls.COLUMNS} FROM messages WHERE id = ?", (msg_id,)
            ).fetchone()

            if row is not None:
                if (
                    row[1] == sender
                    and row[2] == recipient
                    and row[3] == owner_id
                    and row[4] == subject
                    and row[5] == body
                    and row[6] == attachments_str
                ):
                    return cls.from_row(row)
                else:
                    return None
            else:
                Model.db.execute(
                    "INSERT INTO messages (id, sender, recipient, owner, subject, body, attachments) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        msg_id,
                        sender,
                        recipient,
                        owner_id,
                        subject,
                        body,
                        attachments_str,
                    ),
                )
                return cls(
                    id=msg_id,
                    sender=sender,
                    recipient=recipient,
                    owner=owner_id,
                    subject=subject,
                    body=body,
                    attachments=json.loads(attachments_str),
                )

    @classmethod
    def fetch(cls, owner_id, msg_id):
        """Returns the Message (is_read is its state before this fetch), or None."""
        with Model.lock, Model.db:
            row = Model.db.execute(
                f"SELECT {cls.COLUMNS} FROM messages WHERE owner = ? AND id = ? AND deleted = 0",
                (owner_id, msg_id),
            ).fetchone()
            if row is None:
                return None
            Model.db.execute(  # mark the message as read
                "UPDATE messages SET is_read = 1 WHERE owner = ? AND id = ?",
                (owner_id, msg_id),
            )

        return cls.from_row(row)

    def delete(self):
        with Model.lock, Model.db:
            result = Model.db.execute(
                "UPDATE messages SET deleted = 1 WHERE owner = ? AND id = ? AND deleted = 0",
                (self.owner, self.id),
            )

        if result.rowcount > 0:
            self.deleted = True
            return True
        return False
