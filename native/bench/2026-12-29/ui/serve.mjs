// Test only. Serve the compiled synthetic preview and audit assets from memory on loopback.
import { readFileSync, readdirSync } from "node:fs";
import { createServer } from "node:http";
import { extname } from "node:path";
const base = new URL("../../../apps/react-ui/", import.meta.url);
const dist = new URL("dist/", base);
const page = readFileSync(new URL("index.html", dist), "utf8");
if (!page.includes("</head>")) throw Error("missing compiled HTML head");
const assets = new Map([
  ["/audit.html", readFileSync(new URL("audit.html", import.meta.url))],
  ["/audit.js", readFileSync(new URL("audit.js", import.meta.url))],
  ["/fixture.html", page.replace("</head>", '<script src="./axe.min.js"></script></head>')],
  ["/axe.min.js", readFileSync(new URL("node_modules/axe-core/axe.min.js", base))]
]);
const types = {".html":"text/html; charset=utf-8", ".css":"text/css", ".js":"text/javascript",
               ".woff2":"font/woff2", ".png":"image/png", ".svg":"image/svg+xml"};
for (const file of readdirSync(new URL("assets/",dist), {withFileTypes:true})) {
  if (file.isFile() && Object.hasOwn(types,extname(file.name))) {
    const path = "assets/" + file.name;
    assets.set("/" + path,readFileSync(new URL(path, dist)));
  }
}
const server = createServer((request,response) => {
  const path = request.url.split("?")[0];
  if (request.method !== "GET" || !assets.has(path)) {
    response.writeHead(404);
    return response.end();
  }
  response.writeHead(200,{"Content-Type":types[extname(path)],"Cache-Control":"no-store"});
  response.end(assets.get(path));
});
server.listen(0,"127.0.0.1",() => console.log("http://127.0.0.1:" + server.address().port + "/audit.html"));
setTimeout(() => server.close(), 300000).unref();
