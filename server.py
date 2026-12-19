
import os
import json
import hmac
import hashlib
import secrets
from aiohttp import web, WSMsgType

rooms = {}
ITERATIONS = 200_000


def make_password_hash(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS
    )


async def send(ws, data):
    if ws is not None and not ws.closed:
        await ws.send_json(data)


async def health(request):
    return web.json_response({
        "service": "PLAYNEX REMOTE",
        "status": "online"
    })


async def websocket_handler(request):
    ws = web.WebSocketResponse(heartbeat=25)
    await ws.prepare(request)

    role = None
    room_id = None
    room = None

    try:
        first = await ws.receive_json()

        if first.get("type") == "host_register":
            role = "host"
            room_id = first.get("host_id", "")
            password = first.get("password", "")

            if len(room_id) < 20 or len(password) < 12:
                await send(ws, {
                    "type": "error",
                    "message": "Invalid host ID or weak password."
                })
                return ws

            if room_id in rooms:
                await send(ws, {
                    "type": "error",
                    "message": "This host is already registered."
                })
                return ws

            salt = secrets.token_bytes(16)

            room = {
                "host": ws,
                "guest": None,
                "salt": salt,
                "password_hash": make_password_hash(password, salt),
                "accepted": False
            }

            rooms[room_id] = room

            await send(ws, {
                "type": "host_registered",
                "message": "Host is online."
            })

        elif first.get("type") == "guest_join":
            role = "guest"
            room_id = first.get("host_id", "")
            password = first.get("password", "")

            room = rooms.get(room_id)

            if room is None:
                await send(ws, {
                    "type": "error",
                    "message": "Host is offline or unavailable."
                })
                return ws

            if room["guest"] is not None:
                await send(ws, {
                    "type": "error",
                    "message": "Another guest is already connected."
                })
                return ws

            supplied_hash = make_password_hash(
                password,
                room["salt"]
            )

            if not hmac.compare_digest(
                supplied_hash,
                room["password_hash"]
            ):
                await send(ws, {
                    "type": "error",
                    "message": "Incorrect password."
                })
                return ws

            room["guest"] = ws
            room["accepted"] = False

            await send(room["host"], {
                "type": "guest_request",
                "message": "A guest wants to connect."
            })

            await send(ws, {
                "type": "waiting",
                "message": "Waiting for Host approval."
            })

        else:
            await send(ws, {
                "type": "error",
                "message": "Unknown connection request."
            })
            return ws

        async for message in ws:
            if message.type != WSMsgType.TEXT:
                continue

            try:
                data = json.loads(message.data)
            except json.JSONDecodeError:
                continue

            if role == "host":
                guest = room.get("guest")

                if data.get("type") == "decision":
                    decision = data.get("value")

                    if guest is None:
                        continue

                    if decision == "accept":
                        room["accepted"] = True
                        await send(guest, {
                            "type": "accepted",
                            "message": "Host accepted your request."
                        })

                    elif decision == "reject":
                        room["accepted"] = False
                        await send(guest, {
                            "type": "rejected",
                            "message": "Host rejected your request."
                        })
                        room["guest"] = None

                    continue

                if room.get("accepted") and guest is not None:
                    await send(guest, data)

            elif role == "guest":
                host = room.get("host")

                if room.get("accepted") and host is not None:
                    await send(host, data)

    except Exception as exc:
        print("Connection ended:", str(exc))

    finally:
        if role == "host" and room_id in rooms:
            current = rooms.get(room_id)

            if current and current["host"] is ws:
                await send(current.get("guest"), {
                    "type": "host_disconnected"
                })
                rooms.pop(room_id, None)

        elif role == "guest" and room is not None:
            if room.get("guest") is ws:
                room["guest"] = None
                room["accepted"] = False
                await send(room.get("host"), {
                    "type": "guest_disconnected"
                })

    return ws


app = web.Application()
app.router.add_get("/", health)
app.router.add_get("/health", health)
app.router.add_get("/ws", websocket_handler)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "10000"))
    web.run_app(app, host="0.0.0.0", port=port)
