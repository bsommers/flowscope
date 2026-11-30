// probe: catch-sink
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  try {
    JSON.parse(host);
  } catch (err) {
    exec("ping -c 1 " + host, () => {});
  }
  res.end();
});
