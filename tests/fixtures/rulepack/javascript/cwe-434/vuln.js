const fs = require("fs");
function save(dir, name, bytes) {
  fs.writeFileSync(dir + "/" + name, bytes);
}
