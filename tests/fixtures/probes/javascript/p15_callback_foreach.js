// probe: callback-foreach
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const host = req.query.host;
  [host].forEach((h) => exec("ping -c 1 " + h, () => {}));
  res.end();
});
