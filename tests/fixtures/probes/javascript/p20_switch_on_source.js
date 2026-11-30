// probe: switch-on-source
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  let cmd;
  switch (host) {
    case "localhost":
      cmd = "true";
      break;
    default:
      cmd = "ping -c 1 " + host;
  }
  exec(cmd, () => {});
  res.end();
});
