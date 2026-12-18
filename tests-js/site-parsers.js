"use strict";

function isSheshMarker(issuer) {
  return (issuer || "").trim().toLowerCase() === "shesh";
}

function normalizeOtpSecret(secret) {
  return (secret || "").replace(/ /g, "").toUpperCase();
}

function firstNonEmpty(candidates, fallback = "") {
  for (const c of candidates) {
    const t = (c === null || c === undefined ? "" : String(c)).trim();
    if (t) return t;
  }
  return fallback;
}

function splitLabelComponent(issuer, component, emailIsAnAccount = false) {
  const name = (component || "").trim();
  const marker = isSheshMarker(issuer);
  const realIssuer = marker ? "" : (issuer || "").trim();

  const colon = name.indexOf(":");
  if (realIssuer) {
    return { label: realIssuer, account: colon >= 0 ? name.slice(colon + 1).trim() : name };
  }
  if (colon >= 0) {
    return { label: name.slice(0, colon).trim(), account: name.slice(colon + 1).trim() };
  }
  if (emailIsAnAccount && !marker && name.includes("@")) {
    return { label: name.split("@")[0].trim(), account: name };
  }
  return { label: name, account: "" };
}

const DEFAULT_TOTP_ALGORITHM = "SHA1";
const DEFAULT_TOTP_DIGITS = 6;
const DEFAULT_TOTP_PERIOD = 30;

const TOTP_ALGORITHMS = ["SHA1", "SHA256", "SHA512"];

function toInteger(raw) {
  if (typeof raw === "number") return Number.isSafeInteger(raw) ? raw : undefined;
  if (typeof raw === "string") {
    const t = raw.trim();
    if (!/^[+-]?\d+$/.test(t)) return undefined;
    const n = Number(t);
    return Number.isSafeInteger(n) ? n : undefined;
  }
  return undefined;
}

function normalizeTotpAlgorithm(raw) {
  if (typeof raw !== "string") return undefined;
  const value = raw.trim().toUpperCase();
  if (!TOTP_ALGORITHMS.includes(value)) return undefined;
  return value === DEFAULT_TOTP_ALGORITHM ? undefined : value;
}

function normalizeTotpDigits(raw) {
  const value = toInteger(raw);
  if (value === undefined || value < 6 || value > 8) return undefined;
  return value === DEFAULT_TOTP_DIGITS ? undefined : value;
}

function normalizeTotpPeriod(raw) {
  const value = toInteger(raw);
  if (value === undefined || value < 1) return undefined;
  return value === DEFAULT_TOTP_PERIOD ? undefined : value;
}

function totpParams(raw) {
  return {
    algorithm: normalizeTotpAlgorithm(raw.algorithm),
    digits: normalizeTotpDigits(raw.digits),
    period: normalizeTotpPeriod(raw.period),
  };
}

function firstPresent(candidates) {
  for (const c of candidates) {
    if (c !== undefined && c !== null && c !== "") return c;
  }
  return undefined;
}

function makeImportedCode(fields) {
  const label = firstNonEmpty([fields.label], "Imported Code");
  const account = (fields.account || "").trim();
  const distinct = account && account.toLowerCase() !== label.toLowerCase();
  const code = {
    label,
    secret_base32: normalizeOtpSecret(fields.secret),
    logo: fields.logo || null,
    account: distinct ? account : undefined,
    tags: fields.tags,
  };
  if (fields.digits !== undefined) code.digits = fields.digits;
  if (fields.period !== undefined) code.period = fields.period;
  if (fields.algorithm !== undefined) code.algorithm = fields.algorithm;
  return code;
}

function parseOtpauthUri(uri) {
  try {
    const url = new URL(uri.replace("otpauth://", "https://"));
    const secret = url.searchParams.get("secret") || "";
    if (!secret) return null;

    const param = (name) => {
      for (const [key, value] of url.searchParams) {
        if (key.toLowerCase() === name) return value;
      }
      return undefined;
    };
    const params = totpParams({
      algorithm: param("algorithm"),
      digits: param("digits"),
      period: param("period"),
    });

    const path = decodeURIComponent(url.pathname).replace(/^\//, "");
    const issuer = url.searchParams.get("issuer") || "";
    const { label, account } = splitLabelComponent(issuer, path, true);

    let tags;
    const codeDisplay = url.searchParams.get("codeDisplay");
    if (codeDisplay) {
      try {
        const displayData = JSON.parse(codeDisplay);
        if (Array.isArray(displayData.tags) && displayData.tags.length > 0) {
          tags = displayData.tags;
        }
      } catch {
      }
    }

    return makeImportedCode({ label, account, secret, tags, ...params });
  } catch {
    return null;
  }
}

function b64ToBytes(dataParam) {
  if (typeof atob === "function") {
    const binaryStr = atob(dataParam);
    const bytes = new Uint8Array(binaryStr.length);
    for (let i = 0; i < binaryStr.length; i++) bytes[i] = binaryStr.charCodeAt(i);
    return bytes;
  }
  return new Uint8Array(Buffer.from(dataParam, "base64"));
}

function parseGoogleAuthMigration(uri) {
  try {
    const url = new URL(uri.replace("otpauth-migration://", "https://"));
    const dataParam = url.searchParams.get("data");
    if (!dataParam) return [];
    return decodeGoogleMigrationPayload(b64ToBytes(dataParam));
  } catch {
    return [];
  }
}

function decodeGoogleMigrationPayload(data) {
  const items = [];
  let pos = 0;
  while (pos < data.length) {
    const { fieldNum, wireType, newPos } = readTag(data, pos);
    pos = newPos;
    if (wireType === 2) {
      const { value: len, newPos: np2 } = readVarint(data, pos);
      pos = np2;
      const fieldData = data.slice(pos, pos + len);
      pos += len;
      if (fieldNum === 1) {
        const entry = decodeOtpParameters(fieldData);
        if (entry) items.push(entry);
      }
    } else if (wireType === 0) {
      const { newPos: np2 } = readVarint(data, pos);
      pos = np2;
    } else {
      break;
    }
  }
  return items;
}

const GOOGLE_ALGORITHMS = { 1: "SHA1", 2: "SHA256", 3: "SHA512" };
const GOOGLE_DIGITS = { 1: 6, 2: 8 };

function decodeOtpParameters(data) {
  let secret = "";
  let name = "";
  let issuer = "";
  let algorithm;
  let digits;
  let pos = 0;
  while (pos < data.length) {
    const { fieldNum, wireType, newPos } = readTag(data, pos);
    pos = newPos;
    if (wireType === 2) {
      const { value: len, newPos: np2 } = readVarint(data, pos);
      pos = np2;
      const fieldData = data.slice(pos, pos + len);
      pos += len;
      if (fieldNum === 1) secret = bytesToBase32(fieldData);
      else if (fieldNum === 2) name = new TextDecoder().decode(fieldData);
      else if (fieldNum === 3) issuer = new TextDecoder().decode(fieldData);
    } else if (wireType === 0) {
      const { value, newPos: np2 } = readVarint(data, pos);
      pos = np2;
      if (fieldNum === 4) algorithm = GOOGLE_ALGORITHMS[value];
      else if (fieldNum === 5) digits = GOOGLE_DIGITS[value];
    } else {
      break;
    }
  }
  if (!secret) return null;

  const split = splitLabelComponent(issuer, name, true);
  return makeImportedCode({
    label: split.label,
    account: split.account,
    secret,
    ...totpParams({ algorithm, digits }),
  });
}

function readTag(data, pos) {
  const { value, newPos } = readVarint(data, pos);
  return { fieldNum: value >>> 3, wireType: value & 0x7, newPos };
}

function readVarint(data, pos) {
  let value = 0;
  let shift = 0;
  while (pos < data.length) {
    const byte = data[pos++];
    value |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  return { value, newPos: pos };
}

function bytesToBase32(bytes) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let result = "";
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      result += alphabet[(value >>> bits) & 0x1f];
    }
  }
  if (bits > 0) result += alphabet[(value << (5 - bits)) & 0x1f];
  return result;
}

function parseImportPaste(text) {
  const lines = text.split("\n").map((l) => l.trim()).filter(Boolean);
  const items = [];
  for (const line of lines) {
    if (line.toLowerCase().startsWith("otpauth-migration://")) {
      items.push(...parseGoogleAuthMigration(line));
    } else if (line.toLowerCase().startsWith("otpauth://")) {
      const parsed = parseOtpauthUri(line);
      if (parsed) items.push(parsed);
    }
  }
  return items;
}

function parseJsonMultiFormat(data) {
  const aegisEntries = data?.db?.entries ?? data?.entries;
  if (Array.isArray(aegisEntries)) {
    return aegisEntries
      .filter((e) => e.info?.secret)
      .map((e) => makeImportedCode({
        label: firstNonEmpty([e.issuer, e.name]),
        account: e.name,
        secret: e.info.secret,
        ...totpParams({ algorithm: e.info.algo, digits: e.info.digits, period: e.info.period }),
      }));
  }

  if (data?.services && Array.isArray(data.services)) {
    return data.services
      .filter((s) => s.otp?.secret || s.secret)
      .map((s) => makeImportedCode({
        label: firstNonEmpty([s.otp?.issuer, s.issuer, s.name]),
        account: firstNonEmpty([s.otp?.account, s.name]),
        secret: s.otp?.secret || s.secret || "",
        ...totpParams({
          algorithm: s.otp?.algorithm,
          digits: s.otp?.digits,
          period: s.otp?.period,
        }),
      }));
  }

  if (data?.accounts && Array.isArray(data.accounts)) {
    return data.accounts
      .filter((a) => a.secret)
      .map((a) => makeImportedCode({
        label: firstNonEmpty([a.issuerName, a.originalIssuer]),
        account: a.userName,
        secret: a.secret,
        ...totpParams({ algorithm: a.algorithm, digits: a.digits, period: a.timeStep }),
      }));
  }

  if (data?.credentials && Array.isArray(data.credentials)) {
    return extractGenericArray(data.credentials);
  }

  if (Array.isArray(data)) return extractGenericArray(data);

  return [];
}

function extractGenericArray(arr) {
  const items = [];
  for (const item of arr) {
    const secret = item.secret_base32 || item.secret || item.info?.secret || "";
    if (!secret) continue;

    const accountVal = firstNonEmpty([item.account, item.userName, item.name]);
    const labelVal = firstNonEmpty([item.label]);
    const issuerVal = isSheshMarker(item.issuer) ? "" : firstNonEmpty([item.issuer]);

    let label;
    let account;
    if (issuerVal) {
      label = issuerVal;
      account = accountVal || labelVal;
    } else if (labelVal) {
      label = labelVal;
      account = accountVal;
    } else {
      label = accountVal;
      account = "";
    }

    items.push(makeImportedCode({
      label,
      account,
      secret,
      logo: item.logo,
      ...totpParams({
        algorithm: firstPresent([item.algorithm, item.algo]),
        digits: item.digits,
        period: firstPresent([item.period, item.timer, item.timeStep, item.interval]),
      }),
    }));
  }
  return items;
}

function parseCsvMultiFormat(content) {
  const lines = content.split("\n").map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return [];

  const headers = parseCsvLine(lines[0]).map((h) => h.trim().toLowerCase().replace(/"/g, ""));

  const bitwardenTotpIdx = headers.findIndex((h) => h === "login_totp");
  if (bitwardenTotpIdx >= 0) {
    const nameIdx = headers.findIndex((h) => h === "name");
    const items = [];
    for (let i = 1; i < lines.length; i++) {
      const cols = parseCsvLine(lines[i]);
      const totpVal = (cols[bitwardenTotpIdx] || "").trim();
      if (!totpVal) continue;

      const name = firstNonEmpty([cols[nameIdx]], "Imported Code");

      if (totpVal.toLowerCase().startsWith("otpauth://")) {
        const parsed = parseOtpauthUri(totpVal);
        if (parsed) items.push(parsed);
        else items.push(makeImportedCode({ label: name, secret: totpVal }));
      } else if (normalizeOtpSecret(totpVal).length >= 8) {
        items.push(makeImportedCode({ label: name, secret: totpVal }));
      }
    }
    return items;
  }

  const labelIdx = headers.findIndex((h) => ["label", "name", "account", "issuer"].includes(h));
  const secretIdx = headers.findIndex((h) => ["secret_base32", "secret"].includes(h));
  const logoIdx = headers.findIndex((h) => h === "logo");
  const issuerIdx = headers.findIndex((h) => h === "issuer");
  const accountIdx = headers.findIndex((h) => h === "account");
  const algorithmIdx = headers.findIndex((h) => ["algorithm", "algo"].includes(h));
  const digitsIdx = headers.findIndex((h) => h === "digits");
  const periodIdx = headers.findIndex((h) => ["period", "timer", "timestep"].includes(h));

  if (secretIdx === -1) return [];

  const items = [];
  for (let i = 1; i < lines.length; i++) {
    const cols = parseCsvLine(lines[i]);
    const secret = normalizeOtpSecret(cols[secretIdx]);
    if (secret.length < 8) continue;

    const rawIssuer = issuerIdx >= 0 && issuerIdx !== labelIdx ? cols[issuerIdx] : "";
    const issuerVal = isSheshMarker(rawIssuer) ? "" : firstNonEmpty([rawIssuer]);
    const labelVal = firstNonEmpty([cols[labelIdx]]);
    const explicitAccount = accountIdx >= 0 ? firstNonEmpty([cols[accountIdx]]) : "";

    let finalLabel;
    let accountVal;
    if (explicitAccount) {
      finalLabel = labelVal;
      accountVal = explicitAccount;
    } else if (issuerVal) {
      finalLabel = issuerVal;
      accountVal = labelVal;
    } else if (labelVal.includes(":")) {
      finalLabel = labelVal.slice(0, labelVal.indexOf(":")).trim();
      accountVal = labelVal.slice(labelVal.indexOf(":") + 1).trim();
    } else {
      finalLabel = labelVal;
      accountVal = "";
    }

    items.push(makeImportedCode({
      label: finalLabel,
      account: accountVal,
      secret,
      logo: logoIdx >= 0 ? cols[logoIdx] : null,
      ...totpParams({
        algorithm: algorithmIdx >= 0 ? cols[algorithmIdx] : undefined,
        digits: digitsIdx >= 0 ? cols[digitsIdx] : undefined,
        period: periodIdx >= 0 ? cols[periodIdx] : undefined,
      }),
    }));
  }
  return items;
}

function parseCsvLine(line) {
  const cols = [];
  let current = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === "," && !inQuotes) {
      cols.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  cols.push(current.trim());
  return cols;
}

function parseImportFile(content, filename) {
  const ext = filename.split(".").pop()?.toLowerCase();
  if (ext === "json") {
    try {
      return parseJsonMultiFormat(JSON.parse(content));
    } catch {
      return [];
    }
  }
  if (ext === "csv") return parseCsvMultiFormat(content);
  if (ext === "txt") {
    return content.includes("otpauth://") || content.includes("otpauth-migration://")
      ? parseImportPaste(content)
      : [];
  }
  return [];
}

function parseLabel(raw) {
  const s = raw == null ? "" : String(raw);
  const whole = { title: s, subtitle: "" };
  if (!s.endsWith(")")) return whole;
  const open = s.lastIndexOf("(");
  if (open <= 0) return whole;
  const inner = s.slice(open + 1, s.length - 1);
  if (inner.includes("(") || inner.includes(")")) return whole;
  const title = s.slice(0, open).trim();
  const subtitle = inner.trim();
  if (!title || !subtitle) return whole;
  return { title, subtitle };
}

const nodeCrypto = require("crypto");

const AEGIS_VAULT_VERSION = 1;
const AEGIS_DB_VERSION = 2;
const AEGIS_SCRYPT_N = 32768;
const AEGIS_SCRYPT_R = 8;
const AEGIS_SCRYPT_P = 1;
const AEGIS_SLOT_TYPE_PASSWORD = 1;
const AEGIS_SALT_LENGTH = 32;
const AEGIS_KEY_LENGTH = 32;
const AEGIS_NONCE_LENGTH = 12;
const AEGIS_TAG_LENGTH = 16;
const AEGIS_MIN_PASSWORD_LENGTH = 8;

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function hexToBytes(text, expected) {
  if (typeof text !== "string" || text.length !== expected * 2) return null;
  if (!/^[0-9a-fA-F]*$/.test(text)) return null;
  return new Uint8Array(Buffer.from(text, "hex"));
}

function aegisScrypt(password, salt, n, r, p) {
  return new Uint8Array(
    nodeCrypto.scryptSync(Buffer.from(password, "utf8"), Buffer.from(salt), AEGIS_KEY_LENGTH, {
      N: n,
      r,
      p,
      maxmem: 256 * 1024 * 1024,
    })
  );
}

async function importAesKey(raw) {
  return globalThis.crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
}

async function aegisSeal(key, nonce, plaintext) {
  const sealed = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, tagLength: AEGIS_TAG_LENGTH * 8 },
      await importAesKey(key),
      plaintext
    )
  );
  return {
    ciphertext: sealed.slice(0, sealed.length - AEGIS_TAG_LENGTH),
    tag: sealed.slice(sealed.length - AEGIS_TAG_LENGTH),
  };
}

async function aegisOpen(key, nonce, ciphertext, tag) {
  const joined = new Uint8Array(ciphertext.length + tag.length);
  joined.set(ciphertext, 0);
  joined.set(tag, ciphertext.length);
  try {
    return new Uint8Array(
      await globalThis.crypto.subtle.decrypt(
        { name: "AES-GCM", iv: nonce, tagLength: AEGIS_TAG_LENGTH * 8 },
        await importAesKey(key),
        joined
      )
    );
  } catch {
    return null;
  }
}

async function aegisEntryUuid(issuer, name, secret) {
  const input = Buffer.concat([
    Buffer.from(issuer, "utf8"),
    Buffer.from([0]),
    Buffer.from(name, "utf8"),
    Buffer.from([0]),
    Buffer.from(secret, "utf8"),
  ]);
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", input));
  const b = digest.slice(0, 16);
  b[6] = (b[6] & 0x0f) | 0x80;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = bytesToHex(b);
  return (
    hex.slice(0, 8) + "-" + hex.slice(8, 12) + "-" + hex.slice(12, 16) + "-" +
    hex.slice(16, 20) + "-" + hex.slice(20, 32)
  );
}

async function buildAegisDb(rows) {
  const entries = [];
  for (const row of rows) {
    const parsed = parseLabel(row.label);
    const issuer = parsed.title.trim();
    const name = parsed.subtitle.trim();
    const secret = (row.secret_base32 || "").replace(/ /g, "").toUpperCase();
    entries.push({
      type: "totp",
      uuid: await aegisEntryUuid(issuer, name, secret),
      name,
      issuer,
      note: "",
      icon: null,
      info: {
        secret,
        algo: row.algorithm || "SHA1",
        digits: row.digits || 6,
        period: row.period || 30,
      },
    });
  }
  return JSON.stringify({ version: AEGIS_DB_VERSION, entries });
}

function isAegisEncryptedVault(text) {
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    return false;
  }
  return (
    !!value &&
    typeof value.db === "string" &&
    Array.isArray(value.header && value.header.slots) &&
    value.header.slots.length > 0
  );
}

async function encryptAegisVault(dbPlaintext, password) {
  if ([...password].length < AEGIS_MIN_PASSWORD_LENGTH) {
    throw new Error("export_password_too_short");
  }
  const masterKey = new Uint8Array(nodeCrypto.randomBytes(AEGIS_KEY_LENGTH));
  const salt = new Uint8Array(nodeCrypto.randomBytes(AEGIS_SALT_LENGTH));
  const slotNonce = new Uint8Array(nodeCrypto.randomBytes(AEGIS_NONCE_LENGTH));
  const dbNonce = new Uint8Array(nodeCrypto.randomBytes(AEGIS_NONCE_LENGTH));

  const wrapping = aegisScrypt(password, salt, AEGIS_SCRYPT_N, AEGIS_SCRYPT_R, AEGIS_SCRYPT_P);
  const wrapped = await aegisSeal(wrapping, slotNonce, masterKey);
  const db = await aegisSeal(masterKey, dbNonce, Buffer.from(dbPlaintext, "utf8"));

  return JSON.stringify(
    {
      version: AEGIS_VAULT_VERSION,
      header: {
        slots: [
          {
            type: AEGIS_SLOT_TYPE_PASSWORD,
            uuid: nodeCrypto.randomUUID(),
            key: bytesToHex(wrapped.ciphertext),
            key_params: { nonce: bytesToHex(slotNonce), tag: bytesToHex(wrapped.tag) },
            n: AEGIS_SCRYPT_N,
            r: AEGIS_SCRYPT_R,
            p: AEGIS_SCRYPT_P,
            salt: bytesToHex(salt),
          },
        ],
        params: { nonce: bytesToHex(dbNonce), tag: bytesToHex(db.tag) },
      },
      db: Buffer.from(db.ciphertext).toString("base64"),
    },
    null,
    2
  );
}

async function decryptAegisVault(text, password) {
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error("aegis_not_encrypted");
  }
  if (!value || typeof value.db !== "string") throw new Error("aegis_not_encrypted");
  if (value.version !== AEGIS_VAULT_VERSION) {
    throw new Error(
      typeof value.version === "number" ? "aegis_unsupported_version" : "aegis_invalid_file"
    );
  }
  const params = value.header && value.header.params;
  const dbNonce = hexToBytes(params && params.nonce, AEGIS_NONCE_LENGTH);
  const dbTag = hexToBytes(params && params.tag, AEGIS_TAG_LENGTH);
  const slots = value.header && value.header.slots;
  if (!dbNonce || !dbTag || !Array.isArray(slots)) throw new Error("aegis_invalid_file");
  const dbCiphertext = new Uint8Array(Buffer.from(value.db, "base64"));

  for (const slot of slots) {
    if (!slot || slot.type !== AEGIS_SLOT_TYPE_PASSWORD) continue;
    const salt = hexToBytes(slot.salt, AEGIS_SALT_LENGTH);
    const slotNonce = hexToBytes(slot.key_params && slot.key_params.nonce, AEGIS_NONCE_LENGTH);
    const keyTag = hexToBytes(slot.key_params && slot.key_params.tag, AEGIS_TAG_LENGTH);
    const wrapped = hexToBytes(slot.key, AEGIS_KEY_LENGTH);
    const n = slot.n;
    const r = slot.r;
    const p = slot.p;
    if (!salt || !slotNonce || !keyTag || !wrapped) continue;
    if (!Number.isInteger(n) || n < 2 || (n & (n - 1)) !== 0) continue;
    if (!Number.isInteger(r) || r < 1 || !Number.isInteger(p) || p < 1) continue;

    const masterKey = await aegisOpen(aegisScrypt(password, salt, n, r, p), slotNonce, wrapped, keyTag);
    if (!masterKey || masterKey.length !== AEGIS_KEY_LENGTH) continue;
    const plaintext = await aegisOpen(masterKey, dbNonce, dbCiphertext, dbTag);
    if (!plaintext) throw new Error("aegis_wrong_password");
    return Buffer.from(plaintext).toString("utf8");
  }
  throw new Error("aegis_wrong_password");
}

module.exports = {
  isSheshMarker,
  normalizeOtpSecret,
  firstNonEmpty,
  splitLabelComponent,
  makeImportedCode,
  parseOtpauthUri,
  parseGoogleAuthMigration,
  parseImportPaste,
  parseJsonMultiFormat,
  parseCsvMultiFormat,
  parseImportFile,
  parseLabel,
  aegisEntryUuid,
  buildAegisDb,
  isAegisEncryptedVault,
  encryptAegisVault,
  decryptAegisVault,
  AEGIS_MIN_PASSWORD_LENGTH,
};
