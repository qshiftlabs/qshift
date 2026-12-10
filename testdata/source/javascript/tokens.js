const jwt = require("jsonwebtoken");
const { UnsecuredJWT } = require("jose");

jwt.verify(token, secret, { algorithms: ["HS256", "none"] });
const t = new UnsecuredJWT({ sub: "a" }).encode();
jwt.verify(token, secret, { algorithms: ["HS512"] });
