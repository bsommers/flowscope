// probe: ternary-assign
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  const cmd = host ? "ping -c 1 " + host : "true";
  exec(cmd, () => {});
  res.end();
});
