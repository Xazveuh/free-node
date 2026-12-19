const http = require('http');
const net = require('net');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 8080;
const UUID = (process.env.UUID || '3a16a64f-26b5-4eee-94c8-80a6b813c0bc').toLowerCase();

function nodeLinks() {
  let nodes = [];
  try { nodes = JSON.parse(fs.readFileSync(path.join(__dirname, 'nodes.json'), 'utf8')); } catch (e) {}
  if (process.env.NODES) {
    try { nodes = JSON.parse(process.env.NODES); } catch (e) {}
  }
  const ssUser = Buffer.from('chacha20-ietf-poly1305:' + UUID).toString('base64url');
  const links = [];
  for (const n of nodes) {
    links.push('vless://' + UUID + '@' + n.host + ':443' +
      '?encryption=none&security=tls&sni=' + n.host +
      '&type=ws&host=' + n.host + '&path=%2Fws#' + encodeURIComponent(n.name));
    links.push('ss://' + ssUser + '@' + n.host + ':443' +
      '?plugin=' + encodeURIComponent('v2ray-plugin;tls;host=' + n.host + ';path=/ss') +
      '#' + encodeURIComponent(n.name + ' SS'));
  }
  return links;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('ok');
  } else if (url.pathname === '/sub') {
    const body = Buffer.from(nodeLinks().join('\n'), 'utf8').toString('base64');
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(body);
  } else {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('not found');
  }
});

/* ---------- minimal WebSocket (RFC6455) server framing ---------- */
function wsAccept(key) {
  return crypto.createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
}
function wsFrame(data, opcode) {
  const len = data.length;
  let head;
  if (len < 126) { head = Buffer.alloc(2); head[1] = len; }
  else if (len < 65536) { head = Buffer.alloc(4); head[1] = 126; head.writeUInt16BE(len, 2); }
  else { head = Buffer.alloc(10); head[1] = 127; head.writeBigUInt64BE(BigInt(len), 2); }
  head[0] = 0x80 | (opcode === undefined ? 2 : opcode);
  return Buffer.concat([head, data]);
}

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://localhost');
  if ((url.pathname !== '/ws' && url.pathname !== '/ss') || !req.headers['sec-websocket-key']) {
    socket.destroy();
    return;
  }
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
    'Sec-WebSocket-Accept: ' + wsAccept(req.headers['sec-websocket-key']) + '\r\n\r\n'
  );
  socket.setNoDelay(true);

  let buf = Buffer.alloc(0);
  let frags = [];
  let tcp = null;
  let headerDone = false;
  let pending = [];

  function send(data) { if (!socket.destroyed) socket.write(wsFrame(data)); }
  function closeAll() {
    try { socket.destroy(); } catch (e) {}
    if (tcp) try { tcp.destroy(); } catch (e) {}
  }


  /* ---------- Shadowsocks AEAD chacha20-ietf-poly1305 over WS (/ss) ---------- */
  let ssState = null;
  function evpKey(password, keyLen) {
    const pw = Buffer.from(password); let out = Buffer.alloc(0), prev = Buffer.alloc(0);
    while (out.length < keyLen) { prev = crypto.createHash('md5').update(Buffer.concat([prev, pw])).digest(); out = Buffer.concat([out, prev]); }
    return out.subarray(0, keyLen);
  }
  function ssSubkey(password, salt) {
    return Buffer.from(crypto.hkdfSync('sha1', evpKey(password, 32), salt, Buffer.from('ss-subkey'), 32));
  }
  function ssDecryptChunk(st, data) {
    const dec = crypto.createDecipheriv('chacha20-poly1305', st.subkey, st.nonce, { authTagLength: 16 });
    dec.setAuthTag(data.subarray(data.length - 16));
    const out = Buffer.concat([dec.update(data.subarray(0, data.length - 16)), dec.final()]);
    // nonce increment little-endian
    for (let i = 0; i < 12; i++) { st.nonce[i] = (st.nonce[i] + 1) & 0xff; if (st.nonce[i]) break; }
    return out;
  }
  function ssEncryptChunk(st, data) {
    const enc = crypto.createCipheriv('chacha20-poly1305', st.subkey, st.nonce, { authTagLength: 16 });
    const out = Buffer.concat([enc.update(data), enc.final(), enc.getAuthTag()]);
    for (let i = 0; i < 12; i++) { st.nonce[i] = (st.nonce[i] + 1) & 0xff; if (st.nonce[i]) break; }
    return out;
  }
  function handleSS(msg) {
    try {
      if (!ssState) {
        if (msg.length < 32) return closeAll();
        const salt = msg.subarray(0, 32);
        ssState = { subkey: ssSubkey(UUID, salt), nonce: Buffer.alloc(12), buf: msg.subarray(32),
                    outSalt: crypto.randomBytes(32), outSubkey: null, outNonce: Buffer.alloc(12), sentSalt: false };
        ssState.outSubkey = ssSubkey(UUID, ssState.outSalt);
      } else {
        ssState.buf = Buffer.concat([ssState.buf, msg]);
      }
      // parse AEAD chunks
      while (true) {
        if (ssState.buf.length < 2 + 16) return;
        // peek decrypt length (need copy of nonce state; decrypt only when full chunk present)
        const lenPlain = (() => {
          const dec = crypto.createDecipheriv('chacha20-poly1305', ssState.subkey, ssState.nonce, { authTagLength: 16 });
          dec.setAuthTag(ssState.buf.subarray(2, 18));
          return Buffer.concat([dec.update(ssState.buf.subarray(0, 2)), dec.final()]);
        })();
        const payloadLen = lenPlain.readUInt16BE(0);
        if (ssState.buf.length < 18 + payloadLen + 16) return;
        // consume length chunk (advance nonce)
        ssDecryptChunk(ssState, ssState.buf.subarray(0, 18));
        const payload = ssDecryptChunk(ssState, ssState.buf.subarray(18, 18 + payloadLen + 16));
        ssState.buf = ssState.buf.subarray(18 + payloadLen + 16);
        if (!headerDone) {
          // SS address header
          let off = 0; const atyp = payload[off]; off += 1; let host;
          if (atyp === 1) { host = [...payload.subarray(off, off + 4)].join('.'); off += 4; }
          else if (atyp === 3) { const l = payload[off]; off += 1; host = payload.subarray(off, off + l).toString('utf8'); off += l; }
          else if (atyp === 4) { const parts = []; for (let i = 0; i < 8; i++) parts.push(payload.readUInt16BE(off + i * 2).toString(16)); host = parts.join(':'); off += 16; }
          else return closeAll();
          const port = payload.readUInt16BE(off); off += 2;
          const first = payload.subarray(off);
          tcp = net.connect(port, host, () => {
            if (first.length) tcp.write(first);
            for (const p of pending) tcp.write(p);
            pending = [];
          });
          tcp.setNoDelay(true);
          tcp.on('data', d => {
            // chunk into <=16383
            for (let i = 0; i < d.length; i += 16383) {
              const part = d.subarray(i, i + 16383);
              const lenBuf = Buffer.alloc(2); lenBuf.writeUInt16BE(part.length, 0);
              const st = { subkey: ssState.outSubkey, nonce: ssState.outNonce };
              const encLen = ssEncryptChunk(st, lenBuf);
              const encData = ssEncryptChunk(st, part);
              let out = Buffer.concat([encLen, encData]);
              if (!ssState.sentSalt) { out = Buffer.concat([ssState.outSalt, out]); ssState.sentSalt = true; }
              send(out);
            }
          });
          tcp.on('error', closeAll);
          tcp.on('close', closeAll);
          headerDone = true;
        } else if (tcp && tcp.writable) tcp.write(payload);
        else pending.push(payload);
      }
    } catch (e) { closeAll(); }
  }
  const isSS = url.pathname === '/ss';

  function handleVless(msg) {
    try {
      if (msg.length < 18) return closeAll();
      const version = msg[0];
      const uuid = [...msg.subarray(1, 17)].map(b => b.toString(16).padStart(2, '0')).join('');
      const want = UUID.replace(/-/g, '');
      if (uuid !== want) return closeAll();
      let off = 17;
      const addonsLen = msg[off]; off += 1 + addonsLen;
      const cmd = msg[off]; off += 1;
      if (cmd !== 1) return closeAll(); // TCP only
      const port = msg.readUInt16BE(off); off += 2;
      const atyp = msg[off]; off += 1;
      let host;
      if (atyp === 1) { host = [...msg.subarray(off, off + 4)].join('.'); off += 4; }
      else if (atyp === 2) { const l = msg[off]; off += 1; host = msg.subarray(off, off + l).toString('utf8'); off += l; }
      else if (atyp === 3) {
        const parts = [];
        for (let i = 0; i < 8; i++) parts.push(msg.readUInt16BE(off + i * 2).toString(16));
        host = parts.join(':'); off += 16;
      } else return closeAll();
      const payload = msg.subarray(off);
      tcp = net.connect(port, host, () => {
        send(Buffer.from([version, 0]));
        if (payload.length) tcp.write(payload);
        for (const p of pending) tcp.write(p);
        pending = [];
      });
      tcp.setNoDelay(true);
      tcp.on('data', d => send(d));
      tcp.on('error', closeAll);
      tcp.on('close', closeAll);
      headerDone = true;
    } catch (e) { closeAll(); }
  }

  socket.on('data', chunk => {
    buf = Buffer.concat([buf, chunk]);
    while (true) {
      if (buf.length < 2) break;
      const fin = (buf[0] & 0x80) !== 0;
      const opcode = buf[0] & 0x0f;
      const masked = (buf[1] & 0x80) !== 0;
      let len = buf[1] & 0x7f;
      let off = 2;
      if (len === 126) { if (buf.length < off + 2) return; len = buf.readUInt16BE(off); off += 2; }
      else if (len === 127) { if (buf.length < off + 8) return; len = Number(buf.readBigUInt64BE(off)); off += 8; }
      let mask = null;
      if (masked) { if (buf.length < off + 4) return; mask = buf.subarray(off, off + 4); off += 4; }
      if (buf.length < off + len) break;
      let payload = Buffer.from(buf.subarray(off, off + len));
      buf = buf.subarray(off + len);
      if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      if (opcode === 8) return closeAll();
      if (opcode === 9) { if (!socket.destroyed) socket.write(wsFrame(payload, 10)); continue; }
      if (opcode === 10) continue;
      frags.push(payload);
      if (!fin) continue;
      const msg = Buffer.concat(frags); frags = [];
      if (isSS) handleSS(msg);
      else if (!headerDone) handleVless(msg);
      else if (tcp && tcp.writable) tcp.write(msg);
      else pending.push(msg);
    }
  });
  socket.on('error', closeAll);
  socket.on('close', () => { if (tcp) try { tcp.destroy(); } catch (e) {} });
});

server.listen(PORT, () => console.log('listening on ' + PORT));
