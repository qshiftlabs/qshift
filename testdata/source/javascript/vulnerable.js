const crypto = require("node:crypto");
const tls = require("tls");
const jwt = require("jsonwebtoken");

const { privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const ecdh = crypto.createECDH("prime256v1");
const md5 = crypto.createHash("md5").update("x").digest("hex");
const des = crypto.createCipheriv("des-ede3-cbc", key, iv);
const server = tls.createServer({ minVersion: "TLSv1", key, cert });
const token = jwt.sign({ sub: 1 }, privateKey, { algorithm: "RS256" });
const good = crypto.createHash("sha384");
// crypto.createHash("md5") in a comment
const kp = crypto.generateKeyPairSync("ml-dsa-87");
