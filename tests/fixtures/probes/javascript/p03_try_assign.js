// probe: try-assign
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  let cmd;
  try {
    cmd = "ping -c 1 " + host;
  } catch (err) {
    cmd = "true";
  }
  exec(cmd, () => {});
  res.end();
});
