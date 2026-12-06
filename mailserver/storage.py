import hashlib
import json
import os
import sqlite3
import threading
import hmac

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
        {"name": a["name"], "size": a["size"], "sha256": a["sha256"]} for a in attachments # for each attachment only keep these fields as dict
    ]
    return json.dumps(items, sort_keys=True, separators=(",", ":"))


class Storage:

    # init db if not already
    def __init__(self, path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        
        # One shared connection, used from many threads, guarded by a lock.
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock, self._db:
            self._db.executescript(SCHEMA)


    def create_user(self, username, password):
        salt = os.urandom(16)
        hashed = pbkd_hash(password, salt)

        try:
            with self._lock, self._db:
                self._db.execute(
                    "INSERT INTO users (username, password, salt) VALUES (?, ?, ?)", (username, hashed, salt)  # use placeholders to avoid SQL injection
                )
                return True
        except sqlite3.IntegrityError:
            return False


    def authenticate_user(self, username, password):
        with self._lock, self._db:
            row = self._db.execute(
                "SELECT password, salt FROM users WHERE username = ?", (username,)
            ).fetchone()
        
        if row is None:
            return False

        stored_hash, salt = row
        return hmac.compare_digest(stored_hash, pbkd_hash(password, salt))


    def store_message(self, msg_id, sender, recipient, owner_id, subject, body, attachments_list):
        
        attachments_str = attachments(attachments_list)
        
        with self._lock, self._db:

            # search if message with same id already exists
            row = self._db.execute(
                "SELECT * FROM messages WHERE id = ?", (msg_id,)
            ).fetchone()

            if row is not None:
                if row[1] == sender and row[2] == recipient and row[3] == owner_id and row[4] == subject and row[5] == body and row[6] == attachments_str:
                    return "duplicate"  # message already exists with the same content
                else:
                    return "conflict"  # message ID exists but content differs
            
            else:
                self._db.execute(
                    "INSERT INTO messages (id, sender, recipient, owner, subject, body, attachments) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (msg_id, sender, recipient, owner_id, subject, body, attachments_str)
                )
                return "stored"  # new message stored successfully

