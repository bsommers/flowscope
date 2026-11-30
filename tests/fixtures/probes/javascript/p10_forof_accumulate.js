// probe: forof-accumulate
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  let cmd = "ping -c 1 ";
  for (const p of [host]) {
    cmd = cmd + p;
  }
  exec(cmd, () => {});
  res.end();
});
