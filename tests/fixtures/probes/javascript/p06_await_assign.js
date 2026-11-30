// probe: await-assign
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", async (req, res) => {
  const host = req.query.host;
  const cmd = await Promise.resolve("ping -c 1 " + host);
  exec(cmd, () => {});
  res.end();
});
