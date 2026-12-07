import logging
import os
import socket
import threading
import uuid

from common.protocol import recv_message, send_message
from mailserver.storage import Model

DOMAIN = "0.0.0.0"
PORT = 2525
DATA_DIR = os.path.dirname(__file__) + "/data"
log = logging.getLogger("minimail")

# from 5.2
allowed = {
    "before_login": {"REGISTER", "LOGIN", "QUIT", "HELLO"},
    "after_login": {"SEND", "LIST", "FETCH", "DELETE", "QUIT"},
    "after_hello": {"RELAY", "QUIT"},
}


class BadRequest(Exception):
    pass


class Session:
    def __init__(self, sock, addr, mdl):

        self.sock = sock
        self.addr = f"{addr[0]}:{addr[1]}"
        self.storage = mdl
        self.state = "before_login"
        self.user = None
        self.peer_domain = None

        self.handlers = {
            "REGISTER": self.register,
            "LOGIN": self.login,
            "QUIT": self.quit,
            "HELLO": self.hello,
            "SEND": self.send,
            "LIST": self.list,
            "FETCH": self.fetch,
            "DELETE": self.delete,
            "RELAY": self.relay,
        }

    def run(self):
        log.info(f"{self.addr} connected")
        try:
            while True:
                msg = recv_message(self.sock)
                if not self.handle(msg):  # QUIT
                    return

        except OSError as exc:  # one user disconnecting must not stop the server (6.1)
            log.info(f"{self.addr} disconnected ({exc})")

        except (
            Exception
        ):  # A bug while serving one client must not take the whole server down. (5.2)
            log.exception(f"{self.addr} crashed")

        finally:
            self.sock.close()

    def handle(self, msg):
        msg_type = msg.get("type")

        if msg_type not in allowed[self.state]:
            self.reply(msg_type, 403, f"{msg_type} not allowed now")
            return True

        handler = self.handlers[msg_type]
        return handler(msg)

    def reply(self, type, code, message=None, **extra):
        response = {"type": type, "code": code, **extra}
        if message is not None:
            response["message"] = message

        send_message(self.sock, response)
        log.info(f"{self.addr} user={self.user} {type} -> {code} {message or ''}")


def serve():
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
    )
    mdl = Model.initialize(f"{DATA_DIR}/{DOMAIN}.db")

    #   standard socket server code
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((DOMAIN, PORT))
    listener.listen()
    log.info("MiniMail server for %s listening on port %d", DOMAIN, PORT)

    while True:
        sock, addr = listener.accept()
        session = Session(sock, addr, mdl)
        #   handle multiple sessions at once
        threading.Thread(target=session.run, daemon=True).start()


serve()
