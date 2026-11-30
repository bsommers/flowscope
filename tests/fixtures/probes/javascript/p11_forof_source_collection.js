// probe: forof-source-collection
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const hosts = req.query.hosts;
  for (const h of hosts) {
    exec("ping -c 1 " + h, () => {});
  }
  res.end();
});
