// probe: forof-literal-array
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  for (const h of [host]) {
    exec("ping -c 1 " + h, () => {});
  }
  res.end();
});
