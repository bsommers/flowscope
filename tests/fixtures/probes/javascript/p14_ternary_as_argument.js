// probe: ternary-as-argument
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  exec(host ? "ping -c 1 " + host : "true", () => {});
  res.end();
});
