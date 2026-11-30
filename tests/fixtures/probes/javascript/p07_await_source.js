// probe: await-source
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", async (req, res) => {
  const h = await Promise.resolve(req.query.host);
  const cmd = "ping -c 1 " + h;
  exec(cmd, () => {});
  res.end();
});
