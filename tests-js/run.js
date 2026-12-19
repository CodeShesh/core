
"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { spawnSync } = require("child_process");
const P = require("./site-parsers.js");

const FIXTURES = path.join(__dirname, "fixtures");
const UMAMI_USER_AGENTS = path.join(FIXTURES, "umami-user-agents.json");
const ISBOT_PATTERNS = path.join(__dirname, "vendor", "isbot-5.1.42-patterns.json");
const EXPECTED = path.join(__dirname, "expected-site.json");
const UPDATE = process.argv.includes("--update");

const SOURCES = {
  "aegis.json": "Aegis Authenticator",
  "2fas.json": "2FAS Authenticator",
  "lastpass.json": "LastPass Authenticator",
  "andotp.json": "andOTP",
  "raivo.json": "Raivo OTP",
  "bitwarden.csv": "Bitwarden",
  "ente.txt": "Ente Auth",
  "google-migration.txt": "Google Authenticator",
  "plain.txt": "Plain text (otpauth://)",
  "shesh-site-export.json": "Code Shesh — website JSON export",
  "shesh-site-export.csv": "Code Shesh — website CSV export",
  "shesh-site-export.txt": "Code Shesh — website TXT export",
  "shesh-app-export.json": "Code Shesh — desktop JSON export",
  "shesh-app-export.csv": "Code Shesh — desktop CSV export",
  "shesh-app-export.txt": "Code Shesh — desktop TXT export",
};

let failures = 0;
const results = [];

function check(name, cond, detail) {
  if (!cond) {
    failures++;
    console.error(`  FAIL  ${name}${detail ? " — " + detail : ""}`);
  }
  return cond;
}

function normalize(items) {
  return items.map((i) => ({
    label: i.label,
    account: i.account === undefined ? null : i.account,
    secret_base32: i.secret_base32,
    tags: i.tags || [],
    algorithm: i.algorithm === undefined ? null : i.algorithm,
    digits: i.digits === undefined ? null : i.digits,
    period: i.period === undefined ? null : i.period,
  }));
}

const parsed = {};
for (const name of Object.keys(SOURCES)) {
  const file = path.join(FIXTURES, name);
  if (!fs.existsSync(file)) {
    failures++;
    console.error(`  FAIL  missing fixture ${name}`);
    continue;
  }
  const content = fs.readFileSync(file, "utf8");
  parsed[name] = normalize(P.parseImportFile(content, name));
  results.push({ name, source: SOURCES[name], count: parsed[name].length });
}

if (UPDATE) {
  fs.writeFileSync(EXPECTED, JSON.stringify(parsed, null, 2) + "\n", "utf8");
  console.log(`updated ${path.basename(EXPECTED)}`);
}

const expected = JSON.parse(fs.readFileSync(EXPECTED, "utf8"));

console.log("\nsite parsers vs. committed snapshot");
for (const name of Object.keys(parsed)) {
  check(
    name,
    JSON.stringify(parsed[name]) === JSON.stringify(expected[name]),
    "snapshot drift — re-run with --update after reviewing"
  );
}

console.log("\nfixtures produce credentials");
for (const [name, items] of Object.entries(parsed)) {
  check(name, items.length > 0, "parsed to zero credentials");
  for (const item of items) {
    check(
      name,
      /^[A-Z2-7]+$/.test(item.secret_base32),
      `non-base32 secret ${item.secret_base32}`
    );
    check(name, !!item.label, "empty label");
  }
}

console.log("\nwebsite exports carry the expected credentials");
const SITE_SECRETS = [
  "JBSWY3DPEHPK3PXP",
  "NBSWY3DPEB3W64TM",
  "GEZDGNBVGY3TQOJQ",
  "ONXW2ZJAMRXXO2LT",
];
for (const name of ["shesh-site-export.json", "shesh-site-export.csv", "shesh-site-export.txt"]) {
  check(
    name,
    parsed[name].map((i) => i.secret_base32).join(",") === SITE_SECRETS.join(","),
    "secrets differ"
  );
}

console.log("\nwebsite exports round-trip through the website's own parsers");

function storedLabel(item) {
  return item.account ? `${item.label} (${item.account})` : item.label;
}

const SITE_LABELS = ["GitHub (octocat)", "Amazon", "Acme, Inc", "Bank"];
for (const name of ["shesh-site-export.json", "shesh-site-export.csv", "shesh-site-export.txt"]) {
  const got = parsed[name].map(storedLabel);
  check(
    name,
    JSON.stringify(got) === JSON.stringify(SITE_LABELS),
    `re-imported labels ${JSON.stringify(got)} instead of ${JSON.stringify(SITE_LABELS)}`
  );
}

console.log("\ndesktop exports round-trip through the website's parsers");
const APP_EXPECTED = [
  { label: "GitHub", account: "octocat", secret_base32: "JBSWY3DPEHPK3PXP" },
  { label: "Amazon", account: null, secret_base32: "NBSWY3DPEB3W64TM" },
  { label: "Acme, Inc", account: "ops@acme.example", secret_base32: "GEZDGNBVGY3TQOJQ" },
  { label: "Bank", account: null, secret_base32: "ONXW2ZJAMRXXO2LT" },
];
for (const name of ["shesh-app-export.json", "shesh-app-export.csv", "shesh-app-export.txt"]) {
  const got = JSON.stringify(
    parsed[name].map(({ label, account, secret_base32 }) => ({ label, account, secret_base32 }))
  );
  check(name, got === JSON.stringify(APP_EXPECTED), `recovered ${got}`);
}

console.log("\na credential genuinely named \"Shesh\"");
const SHESH_SECRET = "JBSWY3DPEHPK3PXP";
const sheshCases = {
  json: P.parseJsonMultiFormat([
    { label: "Shesh", secret_base32: SHESH_SECRET, logo: null, issuer: "Shesh" },
  ]),
  csv: P.parseCsvMultiFormat(`label,secret_base32,logo,issuer\nShesh,${SHESH_SECRET},,Shesh\n`),
  uri: P.parseImportPaste(`otpauth://totp/Shesh?secret=${SHESH_SECRET}&issuer=Shesh\n`),
};
for (const [format, items] of Object.entries(sheshCases)) {
  check(`genuine "Shesh" (${format})`, items.length === 1, `parsed ${items.length} rows`);
  if (items.length === 1) {
    check(
      `genuine "Shesh" (${format})`,
      storedLabel(items[0]) === "Shesh",
      `stored as "${storedLabel(items[0])}" rather than "Shesh"`
    );
  }
}
check(
  "isSheshMarker",
  P.isSheshMarker("Shesh") && P.isSheshMarker(" shesh ") && P.isSheshMarker("SHESH"),
  "the marker must be matched case-insensitively and untrimmed"
);
check(
  "isSheshMarker",
  !P.isSheshMarker("") && !P.isSheshMarker("Sheshy") && !P.isSheshMarker("GitHub"),
  "only the exact marker may be ignored"
);

console.log("\nnames with punctuation, non-ASCII and RTL text");
const HARD = [
  { label: "Acme (ops), Ltd", secret: "JBSWY3DPEHPK3PXP", splitsOnColon: false },
  { label: "wiki: dev/prod", secret: "NBSWY3DPEB3W64TM", splitsOnColon: true },
  { label: "חשבון הבנק שלי ✓", secret: "GEZDGNBVGY3TQOJQ", splitsOnColon: false },
];
const P_JSON = { algorithm: "SHA1", digits: 6, period: 30 };
const P_CSV = "SHA1,6,30";
const P_URI = "&algorithm=SHA1&digits=6&period=30";
const HARD_EXPORTS = {
  json: JSON.stringify(
    HARD.map((c) => ({
      label: c.label,
      secret_base32: c.secret,
      logo: null,
      issuer: "Shesh",
      ...P_JSON,
    })),
    null,
    2
  ),
  csv:
    "label,secret_base32,logo,issuer,algorithm,digits,period\r\n" +
    `"Acme (ops), Ltd",JBSWY3DPEHPK3PXP,,Shesh,${P_CSV}\r\n` +
    `wiki: dev/prod,NBSWY3DPEB3W64TM,,Shesh,${P_CSV}\r\n` +
    `חשבון הבנק שלי ✓,GEZDGNBVGY3TQOJQ,,Shesh,${P_CSV}\r\n`,
  txt:
    `otpauth://totp/Acme%20%28ops%29%2C%20Ltd?secret=JBSWY3DPEHPK3PXP&issuer=Shesh${P_URI}\n` +
    `otpauth://totp/wiki%3A%20dev/prod?secret=NBSWY3DPEB3W64TM&issuer=Shesh${P_URI}\n` +
    "otpauth://totp/%D7%97%D7%A9%D7%91%D7%95%D7%9F%20%D7%94%D7%91%D7%A0%D7%A7%20" +
    `%D7%A9%D7%9C%D7%99%20%E2%9C%93?secret=GEZDGNBVGY3TQOJQ&issuer=Shesh${P_URI}\n`,
};
for (const [ext, content] of Object.entries(HARD_EXPORTS)) {
  const items = P.parseImportFile(content, `shesh-backup.${ext}`);
  check(`hard names (${ext})`, items.length === 3, `parsed ${items.length} rows`);
  if (items.length !== 3) continue;
  check(
    `hard names (${ext})`,
    items.map((i) => i.secret_base32).join(",") === HARD.map((c) => c.secret).join(","),
    "secrets differ"
  );
  HARD.forEach((cred, i) => {
    const got = storedLabel(items[i]);
    const exact = ext === "json" || !cred.splitsOnColon;
    if (exact) {
      check(`hard names (${ext})`, got === cred.label, `"${got}" instead of "${cred.label}"`);
    } else {
      check(
        `hard names (${ext})`,
        got === "wiki (dev/prod)",
        `the colon split moved: "${got}"`
      );
    }
  });
}

console.log("\nEnte tags become folders");
const ente = parsed["ente.txt"] || [];
check("ente.txt", JSON.stringify(ente[0] && ente[0].tags) === JSON.stringify(["Work", "Dev"]), "tags missing");
check("ente.txt", JSON.stringify(ente[1] && ente[1].tags) === JSON.stringify(["Shopping"]), "tags missing");
check("ente.txt", JSON.stringify(ente[2] && ente[2].tags) === JSON.stringify([]), "empty tag list must stay empty");

console.log("\none name is never stored twice");
const ONE_NAME = [
  ["otpauth://totp/Acme?secret=JBSWY3DPEHPK3PXP", "Acme", null],
  ["otpauth://totp/Amazon?secret=JBSWY3DPEHPK3PXP&issuer=Amazon", "Amazon", null],
  ["otpauth://totp/Amazon:Amazon?secret=JBSWY3DPEHPK3PXP&issuer=Amazon", "Amazon", null],
  ["otpauth://totp/Dropbox:me@example.com?secret=JBSWY3DPEHPK3PXP", "Dropbox", "me@example.com"],
  ["otpauth://totp/user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Google", "Google", "user@example.com"],
  ["otpauth://totp/octocat@example.com?secret=JBSWY3DPEHPK3PXP", "octocat", "octocat@example.com"],
  ["otpauth://totp/me@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Shesh", "me@example.com", null],
];
for (const [uri, label, account] of ONE_NAME) {
  const item = P.parseOtpauthUri(uri);
  const got = item && `${item.label}|${item.account === undefined ? null : item.account}`;
  check(`rule 5/6 (uri)`, got === `${label}|${account}`, `${uri} → ${got}`);
}

const oneNameCsv = P.parseCsvMultiFormat(
  "label,secret_base32,logo,issuer\nGitHub,JBSWY3DPEHPK3PXP,,GitHub\n"
);
check(
  "rule 6 (csv)",
  oneNameCsv.length === 1 && oneNameCsv[0].label === "GitHub" && oneNameCsv[0].account === undefined,
  `a name column repeating the issuer became ${JSON.stringify(oneNameCsv[0])}`
);
const oneNameJson = P.parseJsonMultiFormat([
  { name: "Acme", secret: "JBSWY3DPEHPK3PXP" },
]);
check(
  "rule 5 (json)",
  oneNameJson.length === 1 && oneNameJson[0].label === "Acme" && oneNameJson[0].account === undefined,
  `a lone name field became ${JSON.stringify(oneNameJson[0])}`
);
const csvEmail = P.parseCsvMultiFormat("label,secret_base32\nme@example.com,JBSWY3DPEHPK3PXP\n");
check(
  "rule 5 (csv, no email exception)",
  csvEmail[0].label === "me@example.com" && csvEmail[0].account === undefined,
  `became ${JSON.stringify(csvEmail[0])}`
);

console.log("\nan issuer beside a label column reads the same in JSON and CSV");
const PAIR = { issuer: "GitHub", label: "octocat", secret: "JBSWY3DPEHPK3PXP" };
const pairJson = P.parseJsonMultiFormat([PAIR])[0];
const pairCsv = P.parseCsvMultiFormat(
  `label,secret_base32,issuer\n${PAIR.label},${PAIR.secret},${PAIR.issuer}\n`
)[0];
for (const [format, item] of [["json", pairJson], ["csv", pairCsv]]) {
  check(
    `issuer + label (${format})`,
    item.label === "GitHub" && item.account === "octocat",
    `became ${JSON.stringify(item)}`
  );
}

console.log("\nquotes inside a CSV cell");
const QUOTED = 'Acme "Best", Ltd';
const quoted = P.parseCsvMultiFormat(
  'label,account,secret_base32\n"Acme ""Best"", Ltd",ops@acme.example,JBSWY3DPEHPK3PXP\n'
);
check("quoted CSV cell", quoted.length === 1, `parsed ${quoted.length} rows`);
if (quoted.length === 1) {
  check("quoted CSV cell", quoted[0].label === QUOTED, `label came back as "${quoted[0].label}"`);
  check(
    "quoted CSV cell",
    quoted[0].account === "ops@acme.example",
    `account came back as "${quoted[0].account}"`
  );
}

console.log("\nsecrets written with spaces");
const SPACED = "JBSW Y3DP EHPK 3PXP";
const spacedCases = {
  uri: [P.parseOtpauthUri(`otpauth://totp/GitHub?secret=${encodeURIComponent(SPACED)}`)],
  csv: P.parseCsvMultiFormat(`label,secret_base32\nGitHub,"${SPACED}"\n`),
  json: P.parseJsonMultiFormat([{ label: "GitHub", secret_base32: SPACED }]),
  bitwarden: P.parseCsvMultiFormat(`name,login_totp\nGitHub,"${SPACED}"\n`),
};
for (const [format, items] of Object.entries(spacedCases)) {
  check(`spaced secret (${format})`, items.length === 1 && !!items[0], `parsed ${items.length} rows`);
  if (items.length === 1 && items[0]) {
    check(
      `spaced secret (${format})`,
      items[0].secret_base32 === "JBSWY3DPEHPK3PXP",
      `kept "${items[0].secret_base32}"`
    );
  }
}

console.log("\nnon-default TOTP parameters survive both directions");

const ODD = { label: "Bank", secret: "ONXW2ZJAMRXXO2LT", algorithm: "SHA256", digits: 8, period: 60 };

function oddRow(items) {
  return items.find((i) => i.secret_base32 === ODD.secret);
}

for (const name of ["shesh-app-export.json", "shesh-app-export.csv", "shesh-app-export.txt"]) {
  const row = oddRow(parsed[name] || []);
  check(`app → site params (${name})`, !!row, "the non-default credential is missing");
  if (!row) continue;
  check(
    `app → site params (${name})`,
    row.algorithm === ODD.algorithm && row.digits === ODD.digits && row.period === ODD.period,
    `recovered ${row.algorithm}/${row.digits}/${row.period}`
  );
}

for (const name of ["shesh-site-export.json", "shesh-site-export.csv", "shesh-site-export.txt"]) {
  const row = oddRow(parsed[name] || []);
  check(`site → app params (${name})`, !!row, "the non-default credential is missing");
  if (!row) continue;
  check(
    `site → app params (${name})`,
    row.algorithm === ODD.algorithm && row.digits === ODD.digits && row.period === ODD.period,
    `recovered ${row.algorithm}/${row.digits}/${row.period}`
  );
}

for (const name of ["shesh-app-export.csv", "shesh-site-export.csv"]) {
  const plain = (parsed[name] || []).filter((i) => i.secret_base32 !== ODD.secret);
  check(
    `defaults stay absent (${name})`,
    plain.length > 0 &&
      plain.every((i) => i.algorithm === null && i.digits === null && i.period === null),
    "a default-valued row carried a parameter"
  );
}

const PARAM_SOURCES = {
  "otpauth uri": P.parseImportPaste(
    `otpauth://totp/Bank?secret=${ODD.secret}&algorithm=sha256&digits=8&period=60\n`
  ),
  "otpauth uri (mixed-case param names)": P.parseImportPaste(
    `otpauth://totp/Bank?secret=${ODD.secret}&Algorithm=SHA256&Digits=8&Period=60\n`
  ),
  aegis: P.parseJsonMultiFormat({
    db: { entries: [{ issuer: "Bank", name: "", info: { secret: ODD.secret, algo: "SHA256", digits: 8, period: 60 } }] },
  }),
  "2fas": P.parseJsonMultiFormat({
    services: [{ name: "Bank", otp: { secret: ODD.secret, algorithm: "SHA256", digits: 8, period: 60 } }],
  }),
  lastpass: P.parseJsonMultiFormat({
    accounts: [{ issuerName: "Bank", secret: ODD.secret, algorithm: "SHA256", digits: 8, timeStep: 60 }],
  }),
  raivo: P.parseJsonMultiFormat([
    { issuer: "Bank", secret: ODD.secret, algorithm: "SHA256", digits: "8", timer: "60" },
  ]),
  andotp: P.parseJsonMultiFormat([
    { label: "Bank", secret: ODD.secret, algorithm: "SHA256", digits: 8, period: 60 },
  ]),
  csv: P.parseCsvMultiFormat(
    `label,secret_base32,algorithm,digits,period\nBank,${ODD.secret},SHA256,8,60\n`
  ),
  bitwarden: P.parseCsvMultiFormat(
    `name,login_totp\nBank,"otpauth://totp/Bank?secret=${ODD.secret}&algorithm=SHA256&digits=8&period=60"\n`
  ),
};
for (const [format, items] of Object.entries(PARAM_SOURCES)) {
  check(`params from ${format}`, items.length === 1, `parsed ${items.length} rows`);
  if (items.length !== 1) continue;
  const i = items[0];
  check(
    `params from ${format}`,
    i.algorithm === "SHA256" && i.digits === 8 && i.period === 60,
    `read ${i.algorithm}/${i.digits}/${i.period}`
  );
}

const PARAM_JUNK = [
  ["digits=9", `otpauth://totp/X?secret=${ODD.secret}&digits=9`],
  ["digits=nonsense", `otpauth://totp/X?secret=${ODD.secret}&digits=eight`],
  ["period=0", `otpauth://totp/X?secret=${ODD.secret}&period=0`],
  ["algorithm=MD5", `otpauth://totp/X?secret=${ODD.secret}&algorithm=MD5`],
  ["the defaults themselves", `otpauth://totp/X?secret=${ODD.secret}&algorithm=SHA1&digits=6&period=30`],
];
for (const [what, uri] of PARAM_JUNK) {
  const item = P.parseOtpauthUri(uri);
  check(
    `unusable parameter dropped (${what})`,
    item &&
      item.algorithm === undefined &&
      item.digits === undefined &&
      item.period === undefined,
    `kept ${item && JSON.stringify({ a: item.algorithm, d: item.digits, p: item.period })}`
  );
}

const SLOW_SECRET = Array.from(crypto.randomBytes(16), (b) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[b % 32]).join("");
const SLOW = P.parseOtpauthUri(`otpauth://totp/X?secret=${SLOW_SECRET}&period=301`);
check("a period above 120 seconds is kept so it can be refused", SLOW && SLOW.period === 301, `read ${SLOW && SLOW.period}`);

const GOOGLE_8_SHA256 =
  "otpauth-migration://offline?data=" +
  encodeURIComponent(
    Buffer.from([
      0x0a, 0x1c,
      0x0a, 0x0a, ...Buffer.from("1234567890", "utf8"),
      0x12, 0x04, ...Buffer.from("Bank", "utf8"),
      0x1a, 0x04, ...Buffer.from("Bank", "utf8"),
      0x20, 0x02,
      0x28, 0x02,
      0x30, 0x02,
    ]).toString("base64")
  );
const googleItems = P.parseImportPaste(GOOGLE_8_SHA256 + "\n");
check("google migration params", googleItems.length === 1, `parsed ${googleItems.length} rows`);
if (googleItems.length === 1) {
  const g = googleItems[0];
  check(
    "google migration params",
    g.algorithm === "SHA256" && g.digits === 8 && g.period === undefined,
    `read ${g.algorithm}/${g.digits}/${g.period}`
  );
}

console.log("\nUmami does not take the apps for bots");

function isbotFromList(patterns) {
  const pattern = new RegExp(patterns.join("|"), "i");
  return (userAgent) => typeof userAgent === "string" && userAgent !== "" && pattern.test(userAgent);
}

const isbot = isbotFromList(JSON.parse(fs.readFileSync(ISBOT_PATTERNS, "utf8")));
const umamiCases = JSON.parse(fs.readFileSync(UMAMI_USER_AGENTS, "utf8"));
check("umami user agents", umamiCases.length > 0, "the fixture lists no user agents");
for (const { client, os_version, user_agent } of umamiCases) {
  check(
    `umami user agent (${client}, os_version ${JSON.stringify(os_version)})`,
    typeof user_agent === "string" && user_agent !== "" && !isbot(user_agent),
    `isbot takes ${JSON.stringify(user_agent)} for a bot`
  );
}
for (const bare of ["CodeSheshAndroid/0.1.0", "CodeSheshDesktop/1.0.0"]) {
  check("isbot", isbot(bare), `isbot does not take ${bare} for a bot`);
}

function rustCrosscheck(request) {
  const result = spawnSync(
    "cargo",
    ["run", "--locked", "--quiet", "-p", "shesh-core", "--example", "aegis_crosscheck"],
    {
      cwd: path.join(__dirname, ".."),
      input: JSON.stringify(request),
      encoding: "utf8",
      maxBuffer: 16 * 1024 * 1024,
    }
  );
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error((result.stderr || "").trim() || "exit " + result.status);
  return result.stdout;
}

async function checkEncryptedVault() {
  console.log("\nthe password-encrypted Aegis vault, against this repository's Rust code");

  const APP_ROWS = [
    { label: "GitHub", account: "octocat", secret_base32: "JBSWY3DPEHPK3PXP", algorithm: "SHA1", digits: 6, period: 30 },
    { label: "Amazon", account: null, secret_base32: "NBSWY3DPEB3W64TM", algorithm: "SHA1", digits: 6, period: 30 },
    { label: "Acme, Inc", account: "ops@acme.example", secret_base32: "GEZDGNBVGY3TQOJQ", algorithm: "SHA1", digits: 6, period: 30 },
    { label: "Bank", account: null, secret_base32: "ONXW2ZJAMRXXO2LT", algorithm: "SHA256", digits: 8, period: 60 },
  ];
  const SITE_ROWS = APP_ROWS.map((row) => ({
    label: storedLabel(row),
    secret_base32: row.secret_base32,
    algorithm: row.algorithm,
    digits: row.digits,
    period: row.period,
  }));

  const siteDb = await P.buildAegisDb(SITE_ROWS);

  check(
    "aegis entry uuid",
    (await P.aegisEntryUuid("GitHub", "octocat", "JBSWY3DPEHPK3PXP")) ===
      "16c7215a-e5bf-88de-84d9-419cc82048eb",
    "the derivation moved; portable.rs pins the same literal"
  );

  const appPassword = randomPassword(32);
  let appVault = null;
  try {
    appVault = rustCrosscheck({ mode: "seal", password: appPassword, rows: APP_ROWS });
  } catch (err) {
    check("Rust export", false, "failed: " + err.message);
  }
  if (appVault !== null) {
    check("encrypted detection", P.isAegisEncryptedVault(appVault), "the Rust export was not recognised");
    let appPlaintext = null;
    let openFailure = "opened to something other than text";
    try {
      appPlaintext = await P.decryptAegisVault(appVault, appPassword);
    } catch (err) {
      openFailure = "would not open here: " + err.message;
    }
    if (check("Rust export", typeof appPlaintext === "string", openFailure)) {
      check(
        "Rust export",
        appPlaintext === siteDb,
        "the app's database differs from the website's for the same credentials"
      );
      const items = normalize(P.parseJsonMultiFormat(JSON.parse(appPlaintext)));
      check("Rust export", items.length === 4, "parsed " + items.length + " credentials");
      check(
        "Rust export",
        items.map((i) => i.secret_base32).join(",") ===
          APP_ROWS.map((r) => r.secret_base32).join(","),
        "secrets differ"
      );
      check(
        "Rust export",
        items.map((i) => storedLabel(i)).join("|") ===
          "GitHub (octocat)|Amazon|Acme, Inc (ops@acme.example)|Bank",
        "names did not survive the encrypted round trip"
      );
      const odd = items.find((i) => i.secret_base32 === ODD.secret);
      check(
        "Rust export",
        odd && odd.algorithm === "SHA256" && odd.digits === 8 && odd.period === 60,
        "the non-default parameters were lost"
      );
    }
  }
  for (const name of Object.keys(SOURCES)) {
    check(
      "encrypted detection",
      !P.isAegisEncryptedVault(fs.readFileSync(path.join(FIXTURES, name), "utf8")),
      name + " was mistaken for an encrypted vault"
    );
  }

  const sitePassword = randomPassword(32);
  const siteVault = await P.encryptAegisVault(siteDb, sitePassword);
  check("website export", P.isAegisEncryptedVault(siteVault), "not an encrypted vault");
  try {
    const opened = rustCrosscheck({ mode: "open", password: sitePassword, vault: siteVault });
    check("website export", opened === siteDb, "the Rust code read a different database");
  } catch (err) {
    check("website export", false, "would not open in Rust: " + err.message);
  }

  const roundTripPassword = randomPassword(32);
  const fresh = await P.encryptAegisVault(siteDb, roundTripPassword);
  check(
    "site round trip",
    (await P.decryptAegisVault(fresh, roundTripPassword)) === siteDb,
    "a file this code wrote did not open with the password it was written with"
  );
  check(
    "fresh salt and nonce",
    fresh !== (await P.encryptAegisVault(siteDb, roundTripPassword)),
    "two exports of the same vault produced the same file"
  );
  let refused = "";
  try {
    await P.decryptAegisVault(fresh, randomPassword(31));
  } catch (err) {
    refused = err.message;
  }
  check("wrong password", refused === "aegis_wrong_password", "reported " + refused);
  let tooShort = "";
  try {
    await P.encryptAegisVault(siteDb, randomPassword(P.AEGIS_MIN_PASSWORD_LENGTH - 1));
  } catch (err) {
    tooShort = err.message;
  }
  check(
    "short password",
    tooShort === "export_password_too_short",
    "a " + (P.AEGIS_MIN_PASSWORD_LENGTH - 1) + " character password was accepted"
  );
}

function randomPassword(length) {
  return crypto.randomBytes(length).toString("hex").slice(0, length);
}

async function main() {
  await checkEncryptedVault();

  console.log("\ncompatibility matrix (fixture → credentials parsed)");
  for (const r of results) {
    console.log(`  ${r.source.padEnd(36)} ${r.name.padEnd(24)} ${r.count}`);
  }

  console.log("");
  if (failures > 0) {
    console.error(`${failures} check(s) failed`);
    process.exit(1);
  }
  console.log(`all checks passed (${results.length} fixtures)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
