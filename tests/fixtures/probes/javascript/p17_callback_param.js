// probe: callback-param
const express = require("express");
const { exec } = require("child_process");

const app = express();

app.get("/probe", (req, res) => {
  const withHost = (cb) => cb(req.query.host);
  withHost((h) => exec("ping -c 1 " + h, () => {}));
  res.end();
});
