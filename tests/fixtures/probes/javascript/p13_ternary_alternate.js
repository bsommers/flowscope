// probe: ternary-alternate
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  const cmd = host === "x" ? "true" : "ping -c 1 " + host;
  exec(cmd, () => {});
  res.end();
});
