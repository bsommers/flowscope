// probe: switch-sink-in-case
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  const mode = req.query.mode;
  switch (mode) {
    case "run":
      exec("ping -c 1 " + host, () => {});
      break;
    default:
      break;
  }
  res.end();
});
