import net from 'node:net';

// ── BER (Basic Encoding Rules) ──────────────────────────────────────────────

function berLength(len: number): Buffer {
  if (len < 128) return Buffer.from([len]);
  const chunks: number[] = [];
  while (len > 0) { chunks.unshift(len & 0xff); len >>>= 8; }
  return Buffer.from([0x80 | chunks.length, ...chunks]);
}

function berInteger(tag: number, val: number): Buffer {
  if (val === 0) return Buffer.from([tag, 1, 0]);
  const chunks: number[] = [];
  let v = val;
  while (v > 0) { chunks.unshift(v & 0xff); v >>>= 8; }
  if (chunks[0] & 0x80) chunks.unshift(0);
  return Buffer.concat([Buffer.from([tag]), berLength(chunks.length), Buffer.from(chunks)]);
}

function berOctetString(val: string | Buffer): Buffer {
  const buf = typeof val === 'string' ? Buffer.from(val, 'utf8') : val;
  return Buffer.concat([Buffer.from([0x04]), berLength(buf.length), buf]);
}

function berSequence(children: Buffer[]): Buffer {
  const body = Buffer.concat(children);
  return Buffer.concat([Buffer.from([0x30]), berLength(body.length), body]);
}

function berEnumerated(val: number): Buffer {
  return berInteger(0x0a, val);
}

/** context-specific constructed: 0xa0 | tag | 0x20 */
function berConstructed(tag: number, children: Buffer[]): Buffer {
  const body = Buffer.concat(children);
  return Buffer.concat([Buffer.from([0xa0 | tag | 0x20]), berLength(body.length), body]);
}

// ── LDAP Message Builders ────────────────────────────────────────────────────

let mid = 1;
function nextId(): number { return mid++; }

function buildLdapMessage(messageId: number, protocolOp: Buffer): Buffer {
  return berSequence([berInteger(0x02, messageId), protocolOp]);
}

function buildBindRequest(dn: string, password: string): Buffer {
  const pwdBuf = Buffer.from(password, 'utf8');
  const auth = Buffer.concat([Buffer.from([0x80]), berLength(pwdBuf.length), pwdBuf]);
  const body = Buffer.concat([berInteger(0x02, 3), berOctetString(dn), auth]);
  return buildLdapMessage(nextId(), Buffer.concat([Buffer.from([0x60]), berLength(body.length), body]));
}

function buildSearchRequest(baseDn: string, filter: Buffer, attributes?: string[]): Buffer {
  const attrList = attributes && attributes.length > 0
    ? attributes
    : ['uid', 'mail', 'cn', 'displayName', 'sn'];
  const attrs = berSequence(attrList.map(a => berOctetString(a)));
  const body = Buffer.concat([
    berOctetString(baseDn),
    berEnumerated(2),       // scope: wholeSubtree
    berEnumerated(0),       // derefAliases: never
    berInteger(0x02, 0),    // sizeLimit
    berInteger(0x02, 0),    // timeLimit
    Buffer.from([0x01, 0x01, 0x00]), // typesOnly: false
    filter,
    attrs,
  ]);
  return buildLdapMessage(nextId(), Buffer.concat([Buffer.from([0x63]), berLength(body.length), body]));
}

// ── Filter Builders ──────────────────────────────────────────────────────────

function buildEqualityFilter(attr: string, value: string): Buffer {
  return berConstructed(3, [berOctetString(attr), berOctetString(value)]);
}

/** Build OR filter: (|(attr1=val)(attr2=val)(attr3=val)) */
function buildOrFilter(pairs: Array<{ attr: string; value: string }>): Buffer {
  const children = pairs.map(p => buildEqualityFilter(p.attr, p.value));
  const body = Buffer.concat(children);
  return Buffer.concat([Buffer.from([0xa1]), berLength(body.length), body]);
}

// ── Response Parser ──────────────────────────────────────────────────────────

interface RawEntry {
  dn: string;
  attributes: Record<string, string>;
}

interface RawResponse {
  messageId: number;
  resultCode?: number;
  matchedDN?: string;
  errorMessage?: string;
  entries?: RawEntry[];
}

function parseLdapResponse(buf: Buffer): RawResponse[] {
  const results: RawResponse[] = [];
  let offset = 0;
  while (offset < buf.length) {
    const result = parseMessage(buf, offset);
    if (result) { results.push(result.msg); offset = result.nextOffset; }
    else break;
  }
  return results;
}

function parseMessage(buf: Buffer, offset: number): { msg: RawResponse; nextOffset: number } | null {
  if (offset + 2 > buf.length || buf[offset] !== 0x30) return null;
  offset++;
  const { len, offset: newOff } = readLength(buf, offset);
  offset = newOff;
  const end = offset + len;

  const msgId = readInt(buf, offset);
  offset = msgId.offset;

  const opTag = buf[offset]; offset++;
  const opLen = readLength(buf, offset); offset = opLen.offset;
  const opEnd = offset + opLen.len;

  if (opTag === 0x61) { // BindResponse
    const r = parseBindResponse(buf, offset, msgId.val);
    r.nextOffset = end;
    return r;
  }
  if (opTag === 0x64) { // SearchResultEntry
    return parseSearchEntry(buf, offset, opEnd, msgId.val);
  }
  if (opTag === 0x65) { // SearchResultDone
    const r = parseResultDone(buf, offset, msgId.val);
    r.nextOffset = end;
    return r;
  }
  return { msg: { messageId: msgId.val }, nextOffset: end };
}

function parseBindResponse(buf: Buffer, offset: number, messageId: number): { msg: RawResponse; nextOffset: number } {
  const rc = readInt(buf, offset); offset = rc.offset;
  const dn = readOctetString(buf, offset); offset = dn.offset;
  const errMsg = readOctetString(buf, offset);
  return { msg: { messageId, resultCode: rc.val, matchedDN: dn.val, errorMessage: errMsg.val }, nextOffset: errMsg.offset };
}

function parseSearchEntry(buf: Buffer, offset: number, opEnd: number, messageId: number): { msg: RawResponse; nextOffset: number } {
  const dn = readOctetString(buf, offset); offset = dn.offset;
  if (offset < opEnd && buf[offset] === 0x30) {
    offset++;
    const attrsLen = readLength(buf, offset); offset = attrsLen.offset;
    const attrsEnd = offset + attrsLen.len;
    const attributes: Record<string, string> = {};
    while (offset < attrsEnd && offset < opEnd) {
      if (buf[offset] !== 0x30) break;
      offset++;
      const attrLen = readLength(buf, offset); offset = attrLen.offset;
      const attrEnd = offset + attrLen.len;
      const type = readOctetString(buf, offset); offset = type.offset;
      if (offset < attrEnd && buf[offset] === 0x31) {
        offset++;
        offset = readLength(buf, offset).offset;
        const value = readOctetString(buf, offset);
        if (value.val) attributes[type.val] = value.val;
      }
      offset = attrEnd; // always advance to end of this PartialAttribute
    }
    return { msg: { messageId, entries: [{ dn: dn.val, attributes }] }, nextOffset: opEnd };
  }
  return { msg: { messageId, entries: [{ dn: dn.val, attributes: {} }] }, nextOffset: opEnd };
}

function parseResultDone(buf: Buffer, offset: number, messageId: number): { msg: RawResponse; nextOffset: number } {
  const rc = readInt(buf, offset); offset = rc.offset;
  const dn = readOctetString(buf, offset); offset = dn.offset;
  const errMsg = readOctetString(buf, offset);
  return { msg: { messageId, resultCode: rc.val, matchedDN: dn.val, errorMessage: errMsg.val }, nextOffset: errMsg.offset };
}

// ── Low‑level readers ───────────────────────────────────────────────────────

function readLength(buf: Buffer, offset: number): { len: number; offset: number } {
  const b = buf[offset];
  if (b < 128) return { len: b, offset: offset + 1 };
  const numBytes = b & 0x7f;
  let len = 0;
  for (let i = 0; i < numBytes; i++) len = (len << 8) | buf[offset + 1 + i];
  return { len, offset: offset + 1 + numBytes };
}

function readInt(buf: Buffer, offset: number): { val: number; offset: number } {
  offset++; // eat tag
  const { len, offset: newOff } = readLength(buf, offset);
  offset = newOff;
  let val = 0;
  for (let i = 0; i < len; i++) val = (val << 8) | buf[offset + i];
  return { val, offset: offset + len };
}

function readOctetString(buf: Buffer, offset: number): { val: string; offset: number } {
  offset++; // eat tag
  const { len, offset: newOff } = readLength(buf, offset);
  offset = newOff;
  return { val: buf.slice(offset, offset + len).toString('utf8'), offset: offset + len };
}

// ── Public API ──────────────────────────────────────────────────────────────

export interface LdapBindResult {
  success: boolean;
  error?: string;
}

export interface LdapSearchEntry {
  dn: string;
  attributes: Record<string, string>;
}

export interface LdapSearchResult {
  success: boolean;
  entries: LdapSearchEntry[];
  error?: string;
}

export interface LdapClient {
  bind(dn: string, password: string): Promise<LdapBindResult>;
  search(baseDn: string, filter: string, attributes?: string[]): Promise<LdapSearchResult>;
  unbind(): void;
}

function parseUrl(url: string): { host: string; port: number } {
  const stripped = url.replace(/^ldaps?:\/\//, '');
  const [host, portStr] = stripped.split(':');
  return { host, port: portStr ? parseInt(portStr) : 389 };
}

/** Create a zero‑dependency LDAP client backed by node:net */
export function createLdapClient(ldapUrl: string, timeout = 5000): LdapClient {
  const { host, port } = parseUrl(ldapUrl);
  let socket: net.Socket = new net.Socket();

  function connect(): Promise<void> {
    // Always create a fresh connection — cached dead sockets cause hanging promises.
    socket.removeAllListeners();
    socket.destroy();
    socket = new net.Socket();
    return new Promise((resolve, reject) => {
      socket.setTimeout(timeout);
      socket.once('error', (err: Error) => reject(err));
      socket.once('timeout', () => {
        const err = new Error('LDAP connection timeout');
        socket.destroy(err);
        reject(err);
      });
      socket.connect(port, host, () => resolve());
    });
  }

  function sendReceive(request: Buffer, expectMultiple = false): Promise<RawResponse[]> {
    return new Promise((resolve, reject) => {
      const allResults: RawResponse[] = [];
      let buf = Buffer.alloc(0);

      const onData = (data: Buffer) => {
        buf = Buffer.concat([buf, data]);
        while (true) {
          try {
            const results = parseLdapResponse(buf);
            if (results.length === 0) break;
            const consumed = computeConsumed(buf, results);
            buf = buf.slice(consumed);
            for (const r of results) allResults.push(r);
            if (!expectMultiple || results.some(r => r.resultCode !== undefined)) {
              cleanup();
              resolve(allResults);
              return;
            }
          } catch { break; }
        }
      };

      const onErr = (err: Error) => {
        cleanup();
        reject(err);
      };

      const onClose = () => {
        cleanup();
        reject(new Error('LDAP connection closed'));
      };

      const cleanup = () => {
        socket.removeListener('data', onData);
        socket.removeListener('error', onErr);
        socket.removeListener('close', onClose);
      };

      socket.on('data', onData);
      socket.once('error', onErr);
      socket.once('close', onClose);
      socket.write(request);
    });
  }

  function computeConsumed(buf: Buffer, results: RawResponse[]): number {
    let offset = 0;
    for (let i = 0; i < results.length && offset < buf.length; i++) {
      const parsed = parseMessage(buf, offset);
      if (parsed) offset = parsed.nextOffset;
      else break;
    }
    return offset;
  }

  return {
    async bind(dn: string, password: string): Promise<LdapBindResult> {
      try {
        await connect();
        const msg = buildBindRequest(dn, password);
        const results = await sendReceive(msg);
        const resp = results[0];
        if (resp && resp.resultCode === 0) return { success: true };
        return { success: false, error: resp?.errorMessage || `Bind failed with code ${resp?.resultCode}` };
      } catch (err) {
        return { success: false, error: err instanceof Error ? err.message : String(err) };
      }
    },

    async search(baseDn: string, filterStr: string, attributes?: string[]): Promise<LdapSearchResult> {
      try {
        await connect();

        // Parse simple filter strings: "(|(uid=X)(cn=X)(mail=X))" or "(uid=X)"
        const eqMatches = filterStr.matchAll(/\((\w+)=([^)]+)\)/g);
        const pairs = Array.from(eqMatches, m => ({ attr: m[1], value: m[2] }));

        let filter: Buffer;
        if (pairs.length > 1) {
          filter = buildOrFilter(pairs);
        } else if (pairs.length === 1) {
          filter = buildEqualityFilter(pairs[0].attr, pairs[0].value);
        } else {
          // Pass through as raw OR on uid/cn/mail
          filter = buildOrFilter([
            { attr: 'uid', value: filterStr },
            { attr: 'cn', value: filterStr },
            { attr: 'mail', value: filterStr },
          ]);
        }

        const msg = buildSearchRequest(baseDn, filter, attributes);
        const results = await sendReceive(msg, true);

        const entries: LdapSearchEntry[] = [];
        let doneCode = -1;
        let errorMsg: string | undefined;

        for (const r of results) {
          if (r.entries) {
            for (const e of r.entries) {
              if (e.attributes && Object.keys(e.attributes).length > 0) {
                entries.push({ dn: e.dn, attributes: e.attributes });
              }
            }
          }
          if (r.resultCode !== undefined) doneCode = r.resultCode;
          if (r.errorMessage) errorMsg = r.errorMessage;
        }

        if (doneCode !== 0 && entries.length === 0) {
          return { success: false, entries: [], error: errorMsg || `Search failed with code ${doneCode}` };
        }
        return { success: true, entries };
      } catch (err) {
        return { success: false, entries: [], error: err instanceof Error ? err.message : String(err) };
      }
    },

    unbind(): void {
      socket.destroy();
    },
  };
}
