// probe: control-template
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  const cmd = `ping -c 1 ${host}`;
  exec(cmd, () => {});
  res.end();
});
