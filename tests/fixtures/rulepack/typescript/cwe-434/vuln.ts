import * as fs from "fs";
function save(dir: string, name: string, bytes: Buffer): void {
  fs.writeFileSync(dir + "/" + name, bytes);
}
