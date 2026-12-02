/**
 * NexaDesk Signaling Server
 * -------------------------
 * The server pairs a Windows Host and an Android Client, then relays only
 * the WebRTC setup messages (offer, answer and ICE candidates). Screen video
 * and remote-control data travel directly between the peers over WebRTC.
 *
 * Security protections:
 * - Six-character pairing codes from a 32-character alphabet.
 * - Five failed pairing attempts per client IP in one minute, then a
 *   five-minute per-IP block.
 * - A server-process-wide limit of 60 failed pairing attempts per minute,
 *   followed by a five-minute cooldown for further INVALID codes.
 * - Unused pairing codes expire after ten minutes.
 * - WebSocket messages are limited to 64 KB.
 * - Ping/pong heartbeat terminates dead connections.
 *
 * The global limiter is in memory. If you scale this service to multiple
 * Render instances, move the rate-limit state to a shared store (for example,
 * Redis/Render Key Value) so all instances enforce the same global limit.
 */

const { WebSocketServer, WebSocket } = require("ws");
const crypto = require("crypto");
const net = require("net");

const PORT = Number(process.env.PORT) || 8080;

/* ---------------- SETTINGS ---------------- */

function positiveIntegerFromEnv(name, fallback) {
  const value = Number(process.env[name]);
  return Number.isSafeInteger(value) && value > 0 ? value : fallback;
}

// An unused pairing code stops working after this long.
const ROOM_TTL_MS = positiveIntegerFromEnv(
  "ROOM_TTL_MS",
  10 * 60 * 1000
);

// Wrong pairing codes allowed per address within the rolling time window.
const MAX_FAILED_PER_IP = positiveIntegerFromEnv("MAX_FAILED_PER_IP", 5);
const FAIL_WINDOW_MS = positiveIntegerFromEnv(
  "FAIL_WINDOW_MS",
  60 * 1000
);
const BLOCK_MS = positiveIntegerFromEnv("BLOCK_MS", 5 * 60 * 1000);

// Wrong pairing codes allowed across this server process within the window.
const MAX_FAILED_GLOBAL = positiveIntegerFromEnv(
  "MAX_FAILED_GLOBAL",
  60
);

// Signaling messages are small; video and control data do not pass here.
const MAX_MESSAGE_BYTES = 64 * 1024;

// Flood limits: one address can't hog the server or farm relay logins.
const MAX_CONNECTIONS_PER_IP = positiveIntegerFromEnv("MAX_CONNECTIONS_PER_IP", 20);
const MAX_HOST_REGISTER_PER_IP = positiveIntegerFromEnv("MAX_HOST_REGISTER_PER_IP", 10);
const MAX_MESSAGES_PER_WINDOW = positiveIntegerFromEnv("MAX_MESSAGES_PER_WINDOW", 150);
const MESSAGE_WINDOW_MS = 5 * 1000;
const MAX_ROOMS = positiveIntegerFromEnv("MAX_ROOMS", 500);

// How often to check that WebSocket connections are still alive.
const HEARTBEAT_MS = 30 * 1000;

// Metered TURN configuration. Keep the API key on the signaling server only.
// Render environment variables: METERED_APP_NAME=nexadesk and
// METERED_API_KEY=<credential-specific Metered API key>.
const METERED_APP_NAME = process.env.METERED_APP_NAME || "";
const METERED_API_KEY = process.env.METERED_API_KEY || "";
const METERED_BASE_URL = process.env.METERED_BASE_URL ||
  (METERED_APP_NAME ? `https://${METERED_APP_NAME}.metered.live` : "");
const ICE_CACHE_MS = 5 * 60 * 1000;
const DEFAULT_ICE_SERVERS = [
  { urls: "stun:stun.l.google.com:19302" },
];
let iceCache = { servers: null, fetchedAt: 0 };

// 32 readable characters; excludes 0/O and 1/I.
const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const CODE_LENGTH = 6;

/* ---------------- STATE ---------------- */

// Each room = { hostSocket, clientSocket, createdAt }, keyed by pairing code.
const rooms = new Map();

// IP address -> { fails: [timestamps], blockedUntil }.
const failedByAddress = new Map();

// Rolling list of invalid-code attempts across this Node.js process.
let failedGlobal = [];
let globalBlockedUntil = 0;

/* ---------------- HELPERS ---------------- */

/** Generate a unique, unpredictable six-character pairing code. */
function generatePairingCode() {
  let code;

  do {
    code = "";
    for (let i = 0; i < CODE_LENGTH; i++) {
      code += CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)];
    }
  } while (rooms.has(code));

  return code;
}

/** Safely send a JSON message to an open WebSocket. */
function send(socket, message) {
  if (!socket || socket.readyState !== WebSocket.OPEN) {
    return false;
  }

  try {
    socket.send(JSON.stringify(message));
    return true;
  } catch (error) {
    console.error("WebSocket send failed:", error.message);
    return false;
  }
}

/**
 * Fetch the current STUN/TURN server list from Metered.
 * The API key remains server-side; only the returned ICE credentials are
 * sent to the Host and Android Client. STUN remains as a safe fallback.
 */
async function getIceServers() {
  if (!METERED_APP_NAME || !METERED_API_KEY || !METERED_BASE_URL) {
    return DEFAULT_ICE_SERVERS;
  }

  const now = Date.now();
  if (iceCache.servers && now - iceCache.fetchedAt < ICE_CACHE_MS) {
    return iceCache.servers;
  }

  try {
    const response = await fetch(
      `${METERED_BASE_URL}/api/v1/turn/credentials?apiKey=${encodeURIComponent(METERED_API_KEY)}`,
      { signal: AbortSignal.timeout(5000) }
    );

    if (!response.ok) {
      throw new Error(`Metered returned HTTP ${response.status}`);
    }

    const payload = await response.json();
    const suppliedServers = Array.isArray(payload)
      ? payload
      : Array.isArray(payload?.iceServers)
        ? payload.iceServers
        : [];

    const validServers = suppliedServers.filter((server) => {
      if (!server || typeof server !== "object") return false;
      const urls = Array.isArray(server.urls) ? server.urls : [server.urls];
      return urls.some((url) =>
        typeof url === "string" && /^(stun|stuns|turn|turns):/i.test(url)
      );
    });

    if (validServers.length === 0) {
      throw new Error("Metered returned no valid ICE servers");
    }

    iceCache = { servers: validServers, fetchedAt: now };
    const hasTurn = validServers.some((server) => {
      const urls = Array.isArray(server.urls) ? server.urls : [server.urls];
      return urls.some((url) => typeof url === "string" && /^turns?:/i.test(url));
    });
    console.log(`[TURN] Metered ICE configuration loaded; TURN available: ${hasTurn}`);
    return validServers;
  } catch (error) {
    console.error("[TURN] Could not fetch Metered ICE servers:", error.message);
    return iceCache.servers || DEFAULT_ICE_SERVERS;
  }
}

/** Return a normalized IP address, or null when the value is not an IP. */
function normalizeIp(value) {
  if (typeof value !== "string") {
    return null;
  }

  const address = value.trim();
  return net.isIP(address) ? address.toLowerCase() : null;
}

/**
 * Get the client IP used for per-address limits.
 *
 * On Render, public traffic passes through Cloudflare. Render documents
 * CF-Connecting-IP as the original client address; Cloudflare overwrites
 * caller-supplied values for requests reaching the Render service.
 * Do not use the leftmost X-Forwarded-For value here: callers can supply
 * spoofed values in that header unless the trusted proxy chain is parsed.
 *
 * For local development, fall back to the direct socket address.
 */
function getClientAddress(request) {
  const cloudflareAddress = normalizeIp(
    request.headers["cf-connecting-ip"]
  );

  if (cloudflareAddress) {
    return cloudflareAddress;
  }

  return normalizeIp(request.socket.remoteAddress) || "unknown";
}

function isAddressBlocked(address, now) {
  const record = failedByAddress.get(address);
  return Boolean(record && record.blockedUntil > now);
}

function isGlobalBlocked(now) {
  return globalBlockedUntil > now;
}

/**
 * Record one incorrect pairing code.
 * Returns whether this address or the whole process is now in cooldown.
 */
function recordFailedAttempt(address, now) {
  let record = failedByAddress.get(address);

  if (!record) {
    record = { fails: [], blockedUntil: 0 };
  }

  // Per-address rolling window.
  record.fails = record.fails.filter(
    (timestamp) => now - timestamp < FAIL_WINDOW_MS
  );
  record.fails.push(now);

  if (record.fails.length >= MAX_FAILED_PER_IP) {
    record.blockedUntil = now + BLOCK_MS;
    record.fails = [];
    console.warn(`[security] Address temporarily blocked: ${address}`);
  }

  failedByAddress.set(address, record);

  // Server-process-wide rolling window.
  failedGlobal = failedGlobal.filter(
    (timestamp) => now - timestamp < FAIL_WINDOW_MS
  );
  failedGlobal.push(now);

  if (failedGlobal.length >= MAX_FAILED_GLOBAL) {
    globalBlockedUntil = now + BLOCK_MS;
    failedGlobal = [];
    console.warn("[security] Global invalid-code cooldown started.");
  }

  return {
    addressBlocked: record.blockedUntil > now,
    globalBlocked: isGlobalBlocked(now),
  };
}

/** Close and remove a room, notifying whichever peers are still connected. */
function closeRoom(code, reason) {
  const room = rooms.get(code);
  if (!room) {
    return;
  }

  rooms.delete(code);

  for (const socket of [room.hostSocket, room.clientSocket]) {
    if (socket && socket.roomCode === code) {
      socket.roomCode = null;
      socket.role = null;
      send(socket, { type: "peer-disconnected", reason });
    }
  }

  console.log(`[room ${code}] closed (${reason})`);
}

function sendPairingError(socket, message) {
  send(socket, { type: "error", message });
}

// address -> open connections, and address -> recent host registrations
const connectionsByAddress = new Map();
const registerByAddress = new Map();

function allowRegister(address, now) {
  const recent = (registerByAddress.get(address) || []).filter(
    (t) => now - t < FAIL_WINDOW_MS
  );

  if (recent.length >= MAX_HOST_REGISTER_PER_IP) {
    registerByAddress.set(address, recent);
    return false;
  }

  recent.push(now);
  registerByAddress.set(address, recent);
  return true;
}

/* ---------------- SERVER ---------------- */

const wss = new WebSocketServer({
  port: PORT,
  maxPayload: MAX_MESSAGE_BYTES,
  perMessageDeflate: false,
});

wss.on("connection", (socket, request) => {
  socket.roomCode = null;
  socket.role = null;
  socket.clientAddress = getClientAddress(request);
  socket.isAlive = true;
  socket.msgCount = 0;
  socket.msgWindowStart = Date.now();

  const openFromAddress =
    (connectionsByAddress.get(socket.clientAddress) || 0) + 1;
  connectionsByAddress.set(socket.clientAddress, openFromAddress);

  if (openFromAddress > MAX_CONNECTIONS_PER_IP) {
    socket.close(1013, "Too many connections");
  }

  // A pong means the connection is still alive.
  socket.on("pong", () => {
    socket.isAlive = true;
  });

  socket.on("message", async (raw, isBinary) => {
    // Per-connection flood limit.
    const nowMs = Date.now();

    if (nowMs - socket.msgWindowStart > MESSAGE_WINDOW_MS) {
      socket.msgWindowStart = nowMs;
      socket.msgCount = 0;
    }

    if (++socket.msgCount > MAX_MESSAGES_PER_WINDOW) {
      socket.terminate();
      return;
    }

    if (isBinary) {
      sendPairingError(socket, "Binary messages are not supported.");
      return;
    }

    let msg;
    try {
      msg = JSON.parse(raw.toString("utf8"));
    } catch (error) {
      sendPairingError(socket, "Invalid JSON");
      return;
    }

    if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
      sendPairingError(socket, "Invalid message");
      return;
    }

    if (typeof msg.type !== "string") {
      sendPairingError(socket, "Message type is required");
      return;
    }

    switch (msg.type) {
      /* ---------- HOST REGISTRATION ---------- */

      case "host-register": {
        if (socket.role && socket.role !== "host") {
          sendPairingError(socket, "This connection is already registered as a client.");
          return;
        }

        if (!allowRegister(socket.clientAddress, Date.now())) {
          sendPairingError(socket, "Too many requests. Try again in a minute.");
          return;
        }

        if (rooms.size >= MAX_ROOMS) {
          sendPairingError(socket, "Server is busy. Try again later.");
          return;
        }

        // Re-registering the same host replaces its previous room/code.
        if (socket.roomCode && socket.role === "host") {
          closeRoom(socket.roomCode, "host registered again");
        }

        const code = generatePairingCode();
        rooms.set(code, {
          hostSocket: socket,
          clientSocket: null,
          createdAt: Date.now(),
        });

        socket.roomCode = code;
        socket.role = "host";

        send(socket, {
          type: "host-registered",
          code,
          iceServers: await getIceServers(),
        });

        console.log(`[room ${code}] NexaDesk Host registered`);
        break;
      }

      /* ---------- CLIENT JOIN ---------- */

      case "client-join": {
        if (socket.role) {
          sendPairingError(socket, "This connection is already registered.");
          return;
        }

        const now = Date.now();

        // Per-address lockout applies even if this connection now submits
        // the correct code, matching the documented five-failure rule.
        if (isAddressBlocked(socket.clientAddress, now)) {
          sendPairingError(
            socket,
            "Too many wrong codes. Try again in a few minutes."
          );
          return;
        }

        // Codes are not case-sensitive.
        const code =
          typeof msg.code === "string" ? msg.code.trim().toUpperCase() : "";
        const room = rooms.get(code);

        if (!room) {
          // The global cooldown rejects further INVALID codes, but valid
          // pairing codes remain usable so an attack cannot lock everyone
          // out of legitimate connections.
          if (isGlobalBlocked(now)) {
            sendPairingError(
              socket,
              "Too many wrong codes across the server. Try again in a few minutes."
            );
            return;
          }

          const limits = recordFailedAttempt(socket.clientAddress, now);
          sendPairingError(
            socket,
            limits.addressBlocked || limits.globalBlocked
              ? "Too many wrong codes. Try again in a few minutes."
              : "Invalid pairing code"
          );
          return;
        }

        if (room.clientSocket) {
          sendPairingError(socket, "Room already has a client");
          return;
        }

        room.clientSocket = socket;
        socket.roomCode = code;
        socket.role = "client";

        // Send the Client its ICE configuration before the Host is told to
        // create an offer. The Android client also queues an early offer as
        // a second line of defence against cross-socket timing races.
        const clientIceServers = await getIceServers();

        // The client may have left while the relay details were fetched.
        if (rooms.get(code) !== room || room.clientSocket !== socket) {
          return;
        }

        send(socket, {
          type: "joined",
          code,
          iceServers: clientIceServers,
        });
        send(room.hostSocket, { type: "peer-joined" });

        console.log(`[room ${code}] client joined`);
        break;
      }

      /* ---------- HOST DECLINES THE CLIENT ---------- */

      case "host-reject": {
        const room = socket.role === "host" ? rooms.get(socket.roomCode) : null;

        if (!room || !room.clientSocket) {
          return;
        }

        const declined = room.clientSocket;

        // The code stays usable for the next device.
        room.clientSocket = null;
        room.createdAt = Date.now();
        declined.roomCode = null;
        declined.role = null;

        sendPairingError(declined, "The host declined the connection.");
        declined.close();

        console.log(`[room ${socket.roomCode}] host declined the client`);
        break;
      }

      /* ---------- WEBRTC SIGNALING ---------- */

      case "offer":
      case "answer":
      case "ice-candidate": {
        const room = rooms.get(socket.roomCode);

        if (!room || !socket.role) {
          sendPairingError(socket, "Join a pairing room before sending signaling messages.");
          return;
        }

        // The Host creates the offer; the Android Client creates the answer.
        if (msg.type === "offer" && socket.role !== "host") {
          sendPairingError(socket, "Only the host can send an offer.");
          return;
        }

        if (msg.type === "answer" && socket.role !== "client") {
          sendPairingError(socket, "Only the client can send an answer.");
          return;
        }

        const target = socket.role === "host"
          ? room.clientSocket
          : room.hostSocket;

        // Forward only the expected field, never arbitrary extras.
        const payload = { type: msg.type, from: socket.role };

        if (msg.type === "offer") payload.offer = msg.offer;
        if (msg.type === "answer") payload.answer = msg.answer;
        if (msg.type === "ice-candidate") payload.candidate = msg.candidate;

        send(target, payload);
        break;
      }

      /* ---------- UNKNOWN MESSAGE ---------- */

      default:
        sendPairingError(socket, "Unknown message type");
    }
  });

  /* ---------- DISCONNECTION ---------- */

  socket.on("close", () => {
    const stillOpen = (connectionsByAddress.get(socket.clientAddress) || 1) - 1;

    if (stillOpen <= 0) {
      connectionsByAddress.delete(socket.clientAddress);
    } else {
      connectionsByAddress.set(socket.clientAddress, stillOpen);
    }

    const code = socket.roomCode;
    if (!code) {
      return;
    }

    const room = rooms.get(code);
    if (!room) {
      return;
    }

    // Ignore stale close events if this socket no longer owns the room slot.
    if (
      (socket.role === "host" && room.hostSocket !== socket) ||
      (socket.role === "client" && room.clientSocket !== socket)
    ) {
      return;
    }

    if (socket.role === "client") {
      // Keep the host's code usable after a client disconnects, matching the
      // Host UI's "Waiting again" state. Give the unused code a fresh TTL.
      room.clientSocket = null;
      room.createdAt = Date.now();
      socket.roomCode = null;
      socket.role = null;
      send(room.hostSocket, { type: "peer-disconnected" });
      console.log(`[room ${code}] client disconnected; room remains available`);
      return;
    }

    // If the host disconnects, its room is no longer usable.
    send(room.clientSocket, { type: "peer-disconnected" });
    rooms.delete(code);
    socket.roomCode = null;
    socket.role = null;
    console.log(`[room ${code}] closed (host disconnected)`);
  });

  socket.on("error", (error) => {
    console.error("WebSocket client error:", error.message);
  });
});

wss.on("error", (error) => {
  console.error("WebSocket server error:", error.message);
});

/* ---------------- BACKGROUND CLEAN-UP ---------------- */

// Drop connections that stopped answering pings.
const heartbeat = setInterval(() => {
  for (const socket of wss.clients) {
    if (!socket.isAlive) {
      socket.terminate();
      continue;
    }

    socket.isAlive = false;
    socket.ping();
  }
}, HEARTBEAT_MS);
heartbeat.unref?.();

// Expire unused codes and prune old rate-limit records.
const cleanup = setInterval(() => {
  const now = Date.now();

  for (const [code, room] of rooms) {
    if (!room.clientSocket && now - room.createdAt >= ROOM_TTL_MS) {
      rooms.delete(code);

      // The Host app already reacts to WebSocket close by showing that the
      // signaling connection was lost. Closing forces it to restart and get
      // a fresh code instead of continuing to display an expired code.
      sendPairingError(
        room.hostSocket,
        "Pairing code expired. Restart NexaDesk Host to get a new one."
      );

      if (room.hostSocket.roomCode === code) {
        room.hostSocket.roomCode = null;
        room.hostSocket.role = null;
      }

      if (room.hostSocket.readyState === WebSocket.OPEN) {
        room.hostSocket.close(4001, "Pairing code expired");
      }

      console.log(`[room ${code}] expired (nobody joined)`);
    }
  }

  for (const [address, list] of registerByAddress) {
    const recent = list.filter((t) => now - t < FAIL_WINDOW_MS);

    if (recent.length === 0) {
      registerByAddress.delete(address);
    } else {
      registerByAddress.set(address, recent);
    }
  }

  for (const [address, record] of failedByAddress) {
    record.fails = record.fails.filter(
      (timestamp) => now - timestamp < FAIL_WINDOW_MS
    );

    if (record.fails.length === 0 && record.blockedUntil <= now) {
      failedByAddress.delete(address);
    }
  }

  failedGlobal = failedGlobal.filter(
    (timestamp) => now - timestamp < FAIL_WINDOW_MS
  );

  if (globalBlockedUntil <= now) {
    globalBlockedUntil = 0;
  }
}, 5000);
cleanup.unref?.();

wss.on("close", () => {
  clearInterval(heartbeat);
  clearInterval(cleanup);
});

console.log(`NexaDesk signaling server listening on port ${PORT}`);

// A bug in one message must never take the whole server down.
process.on("unhandledRejection", (error) => {
  console.error("Unhandled rejection:", error);
});

process.on("uncaughtException", (error) => {
  console.error("Uncaught exception:", error);
});

// Render sends SIGTERM on restart: tell everyone, then stop cleanly.
process.on("SIGTERM", () => {
  for (const code of [...rooms.keys()]) {
    closeRoom(code, "server restarting");
  }

  wss.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2000).unref();
});