/**
 * Minimal text-frame WebSocket client for Chrome CDP (Node 18, no deps).
 * Not a general-purpose WebSocket library.
 */
import net from "node:net";
import { createHash, randomBytes } from "node:crypto";
import { EventEmitter } from "node:events";

function buildKey() {
  return randomBytes(16).toString("base64");
}

function acceptKey(secKey) {
  return createHash("sha1")
    .update(secKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
    .digest("base64");
}

export function connectWs(wsUrl) {
  const u = new URL(wsUrl);
  const port = Number(u.port || 80);
  const host = u.hostname;
  const path = u.pathname + u.search;
  const key = buildKey();
  const expected = acceptKey(key);

  const ee = new EventEmitter();
  /** @type {import('node:net').Socket} */
  let socket;
  let open = false;
  let buf = Buffer.alloc(0);

  const api = {
    send(data) {
      if (!open) throw new Error("WebSocket not open");
      const payload = Buffer.from(String(data), "utf8");
      const len = payload.length;
      let header;
      if (len < 126) {
        header = Buffer.alloc(2);
        header[0] = 0x81; // FIN + text
        header[1] = 0x80 | len; // masked
      } else if (len < 65536) {
        header = Buffer.alloc(4);
        header[0] = 0x81;
        header[1] = 0x80 | 126;
        header.writeUInt16BE(len, 2);
      } else {
        header = Buffer.alloc(10);
        header[0] = 0x81;
        header[1] = 0x80 | 127;
        header.writeUInt32BE(0, 2);
        header.writeUInt32BE(len, 6);
      }
      const mask = randomBytes(4);
      const masked = Buffer.alloc(len);
      for (let i = 0; i < len; i++) masked[i] = payload[i] ^ mask[i % 4];
      socket.write(Buffer.concat([header, mask, masked]));
    },
    close() {
      try {
        if (socket) socket.end();
      } catch {
        /* ignore */
      }
    },
    addEventListener(type, fn) {
      ee.on(type, fn);
    },
    removeEventListener(type, fn) {
      ee.off(type, fn);
    },
  };

  return new Promise((resolve, reject) => {
    socket = net.connect({ host, port }, () => {
      socket.write(
        `GET ${path} HTTP/1.1\r\n` +
          `Host: ${host}:${port}\r\n` +
          `Upgrade: websocket\r\n` +
          `Connection: Upgrade\r\n` +
          `Sec-WebSocket-Key: ${key}\r\n` +
          `Sec-WebSocket-Version: 13\r\n` +
          `\r\n`
      );
    });

    let handshakeDone = false;
    socket.on("data", (chunk) => {
      if (!handshakeDone) {
        buf = Buffer.concat([buf, chunk]);
        const idx = buf.indexOf("\r\n\r\n");
        if (idx < 0) return;
        const header = buf.slice(0, idx).toString("utf8");
        buf = buf.slice(idx + 4);
        if (!/101/.test(header.split("\r\n")[0] || "")) {
          reject(new Error("WS handshake failed: " + header.slice(0, 200)));
          socket.destroy();
          return;
        }
        if (!header.includes(expected)) {
          // Some stacks omit exact echo checks in local CDP; continue if 101.
        }
        handshakeDone = true;
        open = true;
        resolve(api);
        if (buf.length) processFrames();
        return;
      }
      buf = Buffer.concat([buf, chunk]);
      processFrames();
    });

    function processFrames() {
      while (buf.length >= 2) {
        const b0 = buf[0];
        const b1 = buf[1];
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let offset = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          offset = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          offset = 10;
        }
        const maskLen = masked ? 4 : 0;
        if (buf.length < offset + maskLen + len) return;
        let payload = buf.slice(offset + maskLen, offset + maskLen + len);
        if (masked) {
          const mask = buf.slice(offset, offset + 4);
          const out = Buffer.alloc(len);
          for (let i = 0; i < len; i++) out[i] = payload[i] ^ mask[i % 4];
          payload = out;
        }
        buf = buf.slice(offset + maskLen + len);
        if (opcode === 0x1) {
          const data = payload.toString("utf8");
          ee.emit("message", { data });
        } else if (opcode === 0x8) {
          open = false;
          socket.end();
        } else if (opcode === 0x9) {
          // ping → pong
          // ignore for CDP
        }
      }
    }

    socket.on("error", (err) => {
      if (!handshakeDone) reject(err);
      else ee.emit("error", err);
    });
  });
}
