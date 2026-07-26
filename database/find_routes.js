const fs = require("fs");
const path = require("path");

const serverPath = path.join(__dirname, "../backend/server.js");
const content = fs.readFileSync(serverPath, "utf8");
const lines = content.split("\n");

console.log("Searching for route patterns in server.js...");
const routeRegex = /app\.(get|post|put|delete|use|patch)\s*\(\s*["']([^"']+)["']/i;

lines.forEach((line, idx) => {
  const match = line.match(routeRegex);
  if (match) {
    console.log(`Line ${idx + 1}: ${match[0]}`);
  }
});
