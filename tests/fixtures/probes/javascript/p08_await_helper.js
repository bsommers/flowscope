// probe: await-helper
const express = require("express");
const { exec } = require("child_process");

const app = express();

async function buildCmd(h) {
  return "ping -c 1 " + h;
}

app.get("/probe", async (req, res) => {
  const host = req.query.host;
  const cmd = await buildCmd(host);
  exec(cmd, () => {});
  res.end();
});
