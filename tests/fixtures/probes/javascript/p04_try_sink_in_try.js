// probe: try-sink-in-try
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  try {
    exec("ping -c 1 " + host, () => {});
  } catch (err) {}
  res.end();
});
