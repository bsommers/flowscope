// probe: switch-assign
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  const mode = req.query.mode;
  let cmd;
  switch (mode) {
    case "off":
      cmd = "true";
      break;
    default:
      cmd = "ping -c 1 " + host;
  }
  exec(cmd, () => {});
  res.end();
});
