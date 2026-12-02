const http = require("http");
function fetchUrl(url) {
  return http.get(url);
}
