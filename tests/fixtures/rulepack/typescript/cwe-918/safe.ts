import * as http from "http";
function fetchUrl(url: string): http.ClientRequest {
  return http.get("https://example.com/health");
}
