// probe: closure-capture
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  const run = () => exec("ping -c 1 " + host, () => {});
  run();
  res.end();
});
