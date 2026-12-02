const http = require("http");
function fetchUrl(url) {
  return http.get("https://example.com/health");
}
